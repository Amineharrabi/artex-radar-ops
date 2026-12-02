output "instance_ip" {
  description = "Public IPv4 of the Radar node."
  value       = exoscale_compute_instance.radar.public_ip_address
}

output "radar_api_url" {
  description = "Base URL to put in the glue .env as GLUE_RADAR_BASE_URL."
  value = var.radar_domain != "" ? "https://${var.radar_domain}" : (
    "http://${exoscale_compute_instance.radar.public_ip_address}:8000"
  )
}

output "ssh" {
  description = "SSH command for the operator."
  value       = "ssh ubuntu@${exoscale_compute_instance.radar.public_ip_address}"
}

output "next_steps" {
  value = <<-EOT
    1. If you set radar_domain, point its DNS A record at ${exoscale_compute_instance.radar.public_ip_address} now (Caddy needs it for the cert).
    2. Wait ~3-5 min for cloud-init, then: ssh ubuntu@${exoscale_compute_instance.radar.public_ip_address} 'systemctl status bounty-radar --no-pager'
    3. On your ARTEX box, create a hunter key against this node:
         glue radar-register --name <you>
       and put GLUE_RADAR_BASE_URL + GLUE_RADAR_API_KEY in the glue .env.
  EOT
}
