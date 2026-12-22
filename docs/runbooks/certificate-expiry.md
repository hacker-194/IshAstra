# Runbook: TLS Certificate Expiring Soon

**Severity**: Warning / Critical
**Owner**: operator-defined

IshAstra listens on plain HTTP port `3000`. TLS is terminated at your reverse
proxy (Caddy, Nginx, or a cloud load balancer).

## Check certificate expiry

```bash
# Inspect the public certificate
openssl s_client -connect your-host:443 -servername your-host </dev/null 2>/dev/null \
  | openssl x509 -noout -dates -subject
```

For Caddy on the host:

```bash
journalctl -u caddy --tail=100 | grep -iE "certificate|renew|error"
```

For certbot-managed certificates:

```bash
certbot certificates
```

## Renew and reload

- **Caddy** renews certificates automatically. If renewal fails, check port
  80/443 reachability and DNS for the hostname, then restart the service.
- **certbot (Nginx/Apache)**:

  ```bash
  certbot renew --dry-run
  certbot renew
  systemctl reload nginx   # or apache2
  ```

- **Cloud load balancer** renews managed certificates automatically. Check the
  load balancer console for provisioning status and domain validation records.

Verify after renewal:

```bash
curl -fsSI https://your-host/api/health
```

## Common causes

| Cause | Fix |
|---|---|
| DNS or port 80/443 blocked | Allow ACME HTTP-01 traffic or switch to DNS validation |
| Expired validation record | Re-publish the DNS TXT record |
| Proxy not reloaded after renewal | Reload or restart the proxy |

## Related

- [Production deployment](../quickstart/production.md)
- [Monitoring](../deployment/monitoring.md)
