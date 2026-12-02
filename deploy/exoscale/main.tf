data "exoscale_template" "os" {
  zone = var.zone
  name = var.template_name
}

resource "exoscale_ssh_key" "operator" {
  name       = "${var.instance_name}-operator"
  public_key = var.ssh_public_key
}

resource "exoscale_security_group" "radar" {
  name        = "${var.instance_name}-sg"
  description = "Bounty Radar node: SSH + API from operator CIDRs; egress open for CT/recon."
}

# --- Ingress: SSH, restricted ---
resource "exoscale_security_group_rule" "ssh" {
  for_each          = toset(var.allowed_cidrs)
  security_group_id = exoscale_security_group.radar.id
  type              = "INGRESS"
  protocol          = "TCP"
  start_port        = 22
  end_port          = 22
  cidr              = each.value
  description       = "SSH from operator"
}

# --- Ingress: HTTPS (Caddy) when a domain is configured ---
resource "exoscale_security_group_rule" "https" {
  for_each          = var.radar_domain != "" ? toset(var.allowed_cidrs) : toset([])
  security_group_id = exoscale_security_group.radar.id
  type              = "INGRESS"
  protocol          = "TCP"
  start_port        = 443
  end_port          = 443
  cidr              = each.value
  description       = "Radar API over HTTPS (Caddy)"
}

# ACME HTTP-01 challenge needs :80 reachable from anywhere while a cert is issued.
resource "exoscale_security_group_rule" "http_acme" {
  count             = var.radar_domain != "" ? 1 : 0
  security_group_id = exoscale_security_group.radar.id
  type              = "INGRESS"
  protocol          = "TCP"
  start_port        = 80
  end_port          = 80
  cidr              = "0.0.0.0/0"
  description       = "Let's Encrypt HTTP-01 challenge"
}

# --- Ingress: plain API on :8000 when there is no domain (operator CIDRs only) ---
resource "exoscale_security_group_rule" "api_plain" {
  for_each          = var.radar_domain == "" ? toset(var.allowed_cidrs) : toset([])
  security_group_id = exoscale_security_group.radar.id
  type              = "INGRESS"
  protocol          = "TCP"
  start_port        = 8000
  end_port          = 8000
  cidr              = each.value
  description       = "Radar API over HTTP (no domain; restricted)"
}

resource "exoscale_compute_instance" "radar" {
  zone               = var.zone
  name               = var.instance_name
  template_id        = data.exoscale_template.os.id
  type               = var.instance_type
  disk_size          = var.disk_size
  ssh_keys           = [exoscale_ssh_key.operator.name]
  security_group_ids = [exoscale_security_group.radar.id]

  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    repo_url    = var.radar_repo_url
    repo_ref    = var.radar_repo_ref
    admin_token = var.radar_admin_token
    user_agent  = var.radar_user_agent
    domain      = var.radar_domain
    public_base = var.radar_domain != "" ? "https://${var.radar_domain}" : "http://PUBLIC_IP:8000"
  })
}
