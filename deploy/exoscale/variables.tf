variable "exoscale_api_key" {
  type        = string
  description = "Exoscale API key (IAM). Prefer the EXOSCALE_API_KEY env var over tfvars."
  sensitive   = true
}

variable "exoscale_api_secret" {
  type        = string
  description = "Exoscale API secret. Prefer the EXOSCALE_API_SECRET env var over tfvars."
  sensitive   = true
}

variable "zone" {
  type        = string
  description = "Exoscale zone."
  default     = "de-fra-1"
  validation {
    condition = contains([
      "ch-gva-2", "ch-dk-2", "de-fra-1", "de-muc-1",
      "at-vie-1", "at-vie-2", "bg-sof-1"
    ], var.zone)
    error_message = "Unknown Exoscale zone."
  }
}

variable "instance_type" {
  type        = string
  description = "Instance type. Radar's compose is tuned for ~6 GB; 8 GB gives headroom."
  default     = "standard.large" # 4 vCPU / 8 GB
}

variable "disk_size" {
  type        = number
  description = "Root disk size in GB (Kafka+Mongo+Redis volumes live here)."
  default     = 80
}

variable "template_name" {
  type        = string
  description = "OS template. Ubuntu 24.04 LTS ships Python 3.12 (Radar needs 3.12/3.13)."
  default     = "Linux Ubuntu 24.04 LTS 64-bit"
}

variable "instance_name" {
  type    = string
  default = "bounty-radar"
}

variable "ssh_public_key" {
  type        = string
  description = "SSH public key material for operator access (ssh-ed25519 AAAA...)."
}

variable "allowed_cidrs" {
  type        = list(string)
  description = "CIDRs allowed to reach SSH (22) and the Radar API (443/8000). Lock to your IP."
  # Default is intentionally NOT 0.0.0.0/0 — set your own address(es).
  validation {
    condition     = length(var.allowed_cidrs) > 0
    error_message = "Set allowed_cidrs to your operator IP(s); do not leave it open."
  }
}

variable "radar_domain" {
  type        = string
  description = "FQDN pointed at this instance. If set, Caddy serves the API over HTTPS (Let's Encrypt). If empty, the API is exposed on :8000 over HTTP to allowed_cidrs only."
  default     = ""
}

variable "radar_admin_token" {
  type        = string
  description = "ADMIN_TOKEN for Radar's /admin API. Generate a long random value."
  sensitive   = true
}

variable "radar_user_agent" {
  type        = string
  description = "Outbound User-Agent Radar presents (identify yourself per program policy)."
  default     = "BountyRadar (bugbounty recon)"
}

variable "radar_repo_url" {
  type    = string
  default = "https://github.com/Amineharrabi/bounty-radar-full.git"
}

variable "radar_repo_ref" {
  type        = string
  description = "Git ref (branch/tag/sha) to deploy."
  default     = "main"
}
