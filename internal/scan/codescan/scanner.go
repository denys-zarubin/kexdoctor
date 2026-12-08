package codescan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
)

// scannerName is the name used on the command line and in Asset.Scanner.
const scannerName = "code"

// skipNoPath is the reason reported when the user named nothing to scan.
const skipNoPath = "no --path given"

// limits bound one run. Tests lower them; the registered scanner uses
// defaultLimits.
type limits struct {
	maxHits     int   // hits after which the walk stops
	maxFiles    int   // regular files after which the walk stops
	maxFileSize int64 // larger files are not opened
	maxWorkers  int   // upper bound on files read in parallel
}

func defaultLimits() limits {
	return limits{maxHits: 50_000, maxFiles: 300_000, maxFileSize: 1 << 20, maxWorkers: 8}
}

// sniffLen is how much of a file is checked for NUL bytes to tell binary
// from text.
const sniffLen = 8 << 10

// skipDirs are directory names that hold dependencies, build output or tool
// state rather than the project's own source. They are skipped wherever they
// appear below a scanned root; a root itself is never skipped.
var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true,
	"node_modules": true, "bower_components": true, "vendor": true, "site-packages": true,
	"dist": true, "build": true, "target": true,
	".venv": true, "venv": true, "__pycache__": true, ".tox": true, ".mypy_cache": true, ".pytest_cache": true,
	".terraform": true, ".next": true, ".cache": true, ".gradle": true,
}

type scanner struct{ lim limits }

func init() { scan.Register(scanner{lim: defaultLimits()}) }

func (scanner) Name() string { return scannerName }

func (scanner) Description() string {
	return "algorithm choices in source code, scripts and configuration files under --path (pattern matching)"
}

// Scan walks the paths the user gave and reports every place a pattern
// matches. It reads files and nothing else.
func (s scanner) Scan(ctx context.Context, env *scan.Env) (scan.Result, error) {
	if len(env.Opts.Paths) == 0 {
		return scan.Result{Skipped: skipNoPath}, nil
	}
	tbl, err := builtinTable()
	if err != nil {
		return scan.Result{}, fmt.Errorf("code scanner: %w", err)
	}
	r := &run{lim: s.lim, env: env, table: tbl, stop: make(chan struct{})}
	r.resolveRoots()
	if len(r.roots) == 0 {
		return scan.Result{Skipped: "no readable path: " + r.firstProblem}, nil
	}
	results := r.scanFiles(ctx)
	return r.result(ctx, results), nil
}

// root is one --path argument.
type root struct {
	given  string     // as the user wrote it, cleaned; used in reports
	real   string     // absolute, symbolic links resolved; what is opened
	isDir  bool       //
	ignore *ignoreSet // from the root's .kexdoctorignore, or nil
}

// job is one file to read.
type job struct {
	seq  int       // position in walk order
	root int       // index into run.roots
	path string    // file to open
	rel  string    // slash-separated path relative to the root; the base name for a file root
	lang *language // nil: decide from the "#!" line
}

type fileResult struct {
	job
	lang      *language
	hits      []hit
	truncated bool
}

// run is the state of one Scan call.
type run struct {
	lim   limits
	env   *scan.Env
	table *table
	roots []*root
	// rootPaths holds the real path of every root, so that a root nested in
	// another is scanned once, under its own name.
	rootPaths map[string]bool

	stop     chan struct{} // closed when the hit limit is reached
	stopOnce sync.Once

	// Written by the walker goroutine, read after it has finished.
	filesSeen int
	fileLimit bool

	mu           sync.Mutex
	problems     int
	firstProblem string
}

// problem records a path that could not be read.
func (r *run) problem(path string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.problems++
	msg := fmt.Sprintf("%s: %v", path, rootCause(err))
	if r.firstProblem == "" {
		r.firstProblem = msg
	}
	if r.problems <= 20 {
		r.env.Logf("code: cannot read %s", msg)
	}
}

// rootCause strips the operation and path that *fs.PathError repeats.
func rootCause(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// resolveRoots checks the --path arguments and loads their ignore files.
func (r *run) resolveRoots() {
	r.rootPaths = map[string]bool{}
	for _, p := range r.env.Opts.Paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		given := filepath.Clean(p)
		real, err := filepath.EvalSymlinks(given)
		if err == nil {
			real, err = filepath.Abs(real)
		}
		if err != nil {
			r.problem(given, err)
			continue
		}
		info, err := os.Stat(real)
		if err != nil {
			r.problem(given, err)
			continue
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			r.problem(given, errors.New("not a regular file or directory"))
			continue
		}
		if r.rootPaths[real] {
			continue // the same path given twice
		}
		r.rootPaths[real] = true
		rt := &root{given: given, real: real, isDir: info.IsDir()}
		if rt.isDir {
			rt.ignore = r.loadIgnore(rt)
		}
		r.roots = append(r.roots, rt)
	}
}

// loadIgnore reads the root's ignore file, if it has one.
func (r *run) loadIgnore(rt *root) *ignoreSet {
	data, err := r.env.ReadFile(filepath.Join(rt.real, ignoreFile), maxIgnoreSize)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			r.env.Logf("code: %s not used: %v", filepath.Join(rt.given, ignoreFile), rootCause(err))
		}
		return nil
	}
	set, warnings := parseIgnore(data)
	for _, w := range warnings {
		r.env.Logf("code: %s: %s", filepath.Join(rt.given, ignoreFile), w)
	}
	return set
}

// scanFiles walks the roots and matches files on a bounded pool of workers.
// It returns the results in walk order.
//
// The walker is the only producer and hands out files in a fixed order.
// Workers never drop a file they were given (unless the context ends), so
// the finished results are always a complete prefix of the walk. That makes
// the output the same from run to run even when the hit limit cuts it short.
func (r *run) scanFiles(ctx context.Context) []fileResult {
	workers := min(max(r.env.Opts.Concurrency, 1), max(r.lim.maxWorkers, 1))
	jobs := make(chan job, 4*workers)
	out := make(chan fileResult, 4*workers)

	go r.walk(ctx, jobs)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.work(ctx, jobs, out)
		}()
	}
	go func() {
		wg.Wait()
		close(out)
	}()

	var results []fileResult
	total := 0
	for res := range out {
		results = append(results, res)
		total += len(res.hits)
		if total >= r.lim.maxHits {
			r.stopOnce.Do(func() { close(r.stop) })
		}
	}
	sort.Slice(results, func(i, j int) bool { return results[i].seq < results[j].seq })
	return results
}

// walk sends every candidate file to the workers and closes jobs when done.
func (r *run) walk(ctx context.Context, jobs chan<- job) {
	defer close(jobs)
	seq := 0
	// send returns false when the run is over.
	send := func(j job) bool {
		j.seq = seq
		seq++
		select {
		case jobs <- j:
			return true
		case <-ctx.Done():
		case <-r.stop:
		}
		return false
	}
	for i, rt := range r.roots {
		if ctx.Err() != nil || r.fileLimit || r.stopped() {
			return
		}
		if !rt.isDir {
			r.filesSeen++
			if j, ok := r.candidate(i, rt.real, filepath.Base(rt.real), nil); ok && !send(j) {
				return
			}
			continue
		}
		r.walkDir(ctx, i, rt, send)
	}
}

func (r *run) stopped() bool {
	select {
	case <-r.stop:
		return true
	default:
		return false
	}
}

// walkDir walks one directory root. Symbolic links are not followed, so the
// walk cannot loop or leave the tree the user named.
func (r *run) walkDir(ctx context.Context, index int, rt *root, send func(job) bool) {
	_ = filepath.WalkDir(rt.real, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil || r.stopped() {
			return fs.SkipAll
		}
		if err != nil {
			// An unreadable directory: note it and go on with the rest.
			r.problem(r.display(rt, relPath(rt.real, path)), err)
			return nil
		}
		if path == rt.real {
			return nil
		}
		rel := relPath(rt.real, path)
		if d.IsDir() {
			if skipDirs[d.Name()] || r.rootPaths[path] || rt.ignore.match(rel, true) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if r.filesSeen >= r.lim.maxFiles {
			r.fileLimit = true
			return fs.SkipAll
		}
		r.filesSeen++
		if r.rootPaths[path] || rt.ignore.match(rel, false) {
			return nil
		}
		if j, ok := r.candidate(index, path, rel, d); ok && !send(j) {
			return fs.SkipAll
		}
		return nil
	})
}

// relPath returns path relative to root with forward slashes. path is root
// or lies below it.
func relPath(root, path string) string {
	rel := strings.TrimPrefix(strings.TrimPrefix(path, root), string(filepath.Separator))
	return filepath.ToSlash(rel)
}

// candidate decides from name and size alone whether a file is worth
// opening. d is nil for a file given directly as a root.
func (r *run) candidate(index int, path, rel string, d fs.DirEntry) (job, bool) {
	// The full path, not rel: the directory a file is in can decide its
	// language (".ssh/config"), also for a file given directly.
	lang, sniff := detectLanguage(filepath.ToSlash(path))
	if lang == nil && !sniff {
		return job{}, false
	}
	var info fs.FileInfo
	var err error
	if d != nil {
		info, err = d.Info()
	} else {
		info, err = os.Stat(path)
	}
	if err != nil {
		r.problem(r.display(r.roots[index], rel), err)
		return job{}, false
	}
	if info.Size() == 0 || info.Size() > r.lim.maxFileSize {
		return job{}, false
	}
	return job{root: index, path: path, rel: rel, lang: lang}, true
}

// display returns the path of a file as the user would write it: the --path
// argument followed by the path below it.
func (r *run) display(rt *root, rel string) string {
	if !rt.isDir || rel == "" {
		return rt.given
	}
	return filepath.Join(rt.given, filepath.FromSlash(rel))
}

// work reads and matches files until jobs is closed.
func (r *run) work(ctx context.Context, jobs <-chan job, out chan<- fileResult) {
	buf := make([]byte, r.lim.maxFileSize+1)
	sc := &scratch{}
	for j := range jobs {
		if ctx.Err() != nil {
			continue // drain so the walker is never left blocked
		}
		res := r.scanFile(j, buf, sc)
		if len(res.hits) > 0 {
			out <- res
		}
	}
}

// scanFile reads one file into buf and matches it. Binary files, files that
// grew past the size limit since they were listed, minified files and
// scripts in a language without patterns produce nothing.
func (r *run) scanFile(j job, buf []byte, sc *scratch) fileResult {
	res := fileResult{job: j, lang: j.lang}
	content, err := readFile(j.path, buf)
	if err != nil {
		r.problem(r.display(r.roots[j.root], j.rel), err)
		return res
	}
	if int64(len(content)) > r.lim.maxFileSize || isBinary(content) {
		return res
	}
	if res.lang == nil {
		if res.lang = languageFromShebang(content); res.lang == nil {
			return res
		}
	}
	if isMinified(content) {
		return res
	}
	res.hits, res.truncated = r.table.scanContent(res.lang, content, sc)
	return res
}

// readFile reads at most len(buf) bytes of a file into buf.
func readFile(path string, buf []byte) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return buf[:n], nil
}

// isBinary reports whether the start of a file contains a NUL byte.
func isBinary(content []byte) bool {
	return bytes.IndexByte(content[:min(len(content), sniffLen)], 0) >= 0
}

// isMinified reports whether more than half of a file sits in lines too long
// to be matched: bundled or generated output, not something a person edits.
func isMinified(content []byte) bool {
	long := 0
	for pos := 0; pos < len(content); {
		n := bytes.IndexByte(content[pos:], '\n')
		if n < 0 {
			n = len(content) - pos
		}
		if n > maxLineLen {
			long += n
		}
		pos += n + 1
	}
	return 2*long > len(content)
}

// result turns the per-file results into assets and explains anything that
// made the run incomplete.
func (r *run) result(ctx context.Context, results []fileResult) scan.Result {
	var res scan.Result
	ids := map[string]bool{}
	truncated, hitLimit := 0, false
	for _, fr := range results {
		if fr.truncated {
			truncated++
		}
		for _, h := range fr.hits {
			if len(res.Assets) >= r.lim.maxHits {
				hitLimit = true
				break
			}
			res.Assets = append(res.Assets, r.asset(fr, h, ids))
		}
	}
	var reasons []string
	if hitLimit || r.stopped() {
		reasons = append(reasons, fmt.Sprintf("stopped at the limit of %d hits; narrow --path or list generated files in %s", r.lim.maxHits, ignoreFile))
	}
	if r.fileLimit {
		reasons = append(reasons, fmt.Sprintf("stopped after %d files; narrow --path", r.lim.maxFiles))
	}
	if truncated > 0 {
		reasons = append(reasons, fmt.Sprintf("%d files had more than %d hits; only the first %d of each are reported", truncated, maxHitsPerFile, maxHitsPerFile))
	}
	if r.problems > 0 {
		reasons = append(reasons, fmt.Sprintf("%d paths could not be read (first: %s)", r.problems, r.firstProblem))
	}
	if err := ctx.Err(); err != nil {
		reasons = append(reasons, "interrupted: "+err.Error())
	}
	res.Partial = strings.Join(reasons, "; ")
	r.env.Logf("code: %d files seen, %d with hits, %d hits", r.filesSeen, len(results), len(res.Assets))
	return res
}

// asset builds the asset for one hit.
func (r *run) asset(fr fileResult, h hit, ids map[string]bool) model.Asset {
	rt := r.roots[fr.root]
	p := h.pat
	a := model.Asset{
		ID:       r.assetID(fr, h, ids),
		Kind:     model.KindCodeReference,
		Name:     fr.rel + ":" + strconv.Itoa(h.line),
		Usage:    p.Usage,
		Location: model.Location{Path: r.display(rt, fr.rel), Line: h.line},
		Algorithms: []model.Algorithm{{
			Raw:    h.raw,
			Scheme: p.Scheme,
			Role:   model.RoleReferenced,
			Bits:   h.bits,
		}},
		Scanner: scannerName,
	}
	a.SetAttr(attrPattern, p.ID)
	a.SetAttr(attrDescription, p.Description)
	a.SetAttr(attrCategory, p.Category)
	a.SetAttr(attrLanguage, fr.lang.name)
	a.SetAttr(attrConfidence, p.Confidence)
	a.SetAttr(attrMatch, h.match)
	a.SetAttr(attrRoot, rt.given)
	if h.listIndex > 0 {
		a.SetAttr(attrListIndex, strconv.Itoa(h.listIndex))
		a.SetAttr(attrListSize, strconv.Itoa(h.listSize))
	}
	return a
}

// Attribute keys of the assets this scanner emits. doc.go describes them.
const (
	attrPattern     = "pattern"
	attrDescription = "description"
	attrCategory    = "category"
	attrLanguage    = "language"
	attrConfidence  = "confidence"
	attrMatch       = "match"
	attrRoot        = "root"
	attrListIndex   = "list_index"
	attrListSize    = "list_size"
)

// assetID derives the asset ID from what identifies a hit inside its root:
// pattern, relative path, line, matched text and algorithm. The root is left
// out so that the ID survives a checkout in another directory. Two roots
// that hold the same file would then collide; the later one adds its root.
func (r *run) assetID(fr fileResult, h hit, ids map[string]bool) string {
	parts := []string{h.pat.ID, fr.rel, strconv.Itoa(h.line), h.match, h.raw, strconv.Itoa(h.bits)}
	id := model.NewAssetID(model.KindCodeReference, parts...)
	if ids[id] {
		parts = append(parts, r.roots[fr.root].given)
		id = model.NewAssetID(model.KindCodeReference, parts...)
	}
	for n := 2; ids[id]; n++ {
		id = model.NewAssetID(model.KindCodeReference, append(parts, strconv.Itoa(n))...)
	}
	ids[id] = true
	return id
}
