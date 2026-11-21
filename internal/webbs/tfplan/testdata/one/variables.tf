# Tokens, fingerprints and secret values are variables: nothing secret is in these files (Q-SEC-4).

variable "window_minutes" {
  type        = number
  default     = 5
  description = "Minutes the box waits for the apply to be confirmed before it rolls back."
}

variable "edge1_endpoint" {
  type    = string
  default = "unix:///run/dmz/dmzd.sock"
}

variable "edge1_token" {
  type      = string
  sensitive = true
}

variable "edge1_cert_sha256" {
  type    = string
  default = ""
}

variable "secret_wan_ipv6_tunnel_update_password_file" {
  type      = string
  sensitive = true
  ephemeral = true
  # password of the 6in4 tunnel broker's update API
}
