variable "PLATFORM" {
  default = "linux/amd64"
}

group "default" {
  targets = ["cli-debian", "cli-alpine"]
}

group "debian" {
  targets = ["cli-debian"]
}

group "alpine" {
  targets = ["cli-alpine"]
}

target "common" {
  context   = "."
  platforms = [PLATFORM]
}

target "cli-debian" {
  inherits   = ["common"]
  dockerfile = "Dockerfile.debian"
  target     = "cli"
  tags       = ["blockmerge:debian"]
}

target "cli-alpine" {
  inherits   = ["common"]
  dockerfile = "Dockerfile.alpine"
  target     = "cli"
  tags       = ["blockmerge:alpine"]
}
