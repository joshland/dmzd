# Tokens, fingerprints and secret values are variables: nothing secret is in these files (Q-SEC-4).

variable "window_minutes" {
  type        = number
  default     = 5
  description = "Minutes the box waits for the apply to be confirmed before it rolls back."
}

variable "hosta_endpoint" {
  type    = string
  default = "unix:///run/dmz/dmzd.sock"
}

variable "hosta_token" {
  type      = string
  sensitive = true
}

variable "hosta_cert_sha256" {
  type    = string
  default = ""
}

variable "hostb_endpoint" {
  type    = string
  default = "unix:///run/dmz/dmzd.sock"
}

variable "hostb_token" {
  type      = string
  sensitive = true
}

variable "hostb_cert_sha256" {
  type    = string
  default = ""
}

variable "secret_ha_auth_pass_file" {
  type      = string
  sensitive = true
  ephemeral = true
  # VRRP password of the HA pair (at most 8 characters)
}

variable "secret_ha_sync_key_file" {
  type      = string
  sensitive = true
  ephemeral = true
  # HMAC key of the shared-WAN guard's sync channel (at least 32 bytes; not the VRRP secret)
}
