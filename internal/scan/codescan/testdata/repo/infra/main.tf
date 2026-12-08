resource "tls_private_key" "ca" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}

resource "aws_lb_listener" "https" {
  port       = 443
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}
