#!/usr/bin/env python3
"""Validate a CycloneDX 1.7 document against the official JSON schema.

usage: validate_cbom.py SCHEMA_DIR BOM.json

SCHEMA_DIR holds bom-1.7.schema.json and the three files it refers to
(spdx, jsf-0.82, cryptography-defs), as downloaded from
https://github.com/CycloneDX/specification/tree/1.7.2/schema . They are
registered under their $id so no network access is needed. Requires
`pip install 'jsonschema[format]' referencing`. Not run by `go test`.
"""
import json
import pathlib
import sys

import jsonschema
from referencing import Registry, Resource


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    schema_dir = pathlib.Path(sys.argv[1])
    resources = []
    main_schema = None
    for name in ("bom-1.7", "spdx", "jsf-0.82", "cryptography-defs"):
        doc = json.loads((schema_dir / f"{name}.schema.json").read_text())
        if name == "bom-1.7":
            main_schema = doc
        resources.append((doc["$id"], Resource.from_contents(doc)))
    registry = Registry().with_resources(resources)
    validator_class = jsonschema.validators.validator_for(main_schema)
    validator = validator_class(
        main_schema, registry=registry, format_checker=jsonschema.FormatChecker()
    )
    bom = json.loads(pathlib.Path(sys.argv[2]).read_text())
    errors = sorted(validator.iter_errors(bom), key=lambda e: list(e.absolute_path))
    for e in errors:
        print("/".join(str(p) for p in e.absolute_path) + ": " + e.message)
    if errors:
        return 1
    print("valid")
    return 0


if __name__ == "__main__":
    sys.exit(main())
