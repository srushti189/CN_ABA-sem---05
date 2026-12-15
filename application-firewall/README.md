# NetGuard HTTP Firewall Proxy

NetGuard is a small educational HTTP forward proxy. It demonstrates how a proxy can apply application-layer rules to a request before forwarding it to an origin server.

## What it does

- Checks HTTP destination domains, URL path fragments, and methods against `config.json`.
- Returns HTTP 403 for blocked HTTP requests and forwards allowed requests.
- Checks the destination host for HTTPS CONNECT and tunnels TLS on port 443. HTTPS paths and contents remain encrypted and are not inspected.
- Records allow, block, tunnel, and connection error decisions in `logs/firewall.log`.

This is a learning project. It does not capture packets, filter IP networks, or provide production security.

## Run

Requires Python 3.10 or newer; there are no third-party dependencies.

```bash
python3 main.py --host 127.0.0.1 --port 8080
```

Test a blocked request in another terminal:

```bash
curl -i -x http://127.0.0.1:8080 http://testsafebrowsing.appspot.com/
```

The example host is blocked by the default policy. To try an allowed HTTPS tunnel:

```bash
curl -i -x http://127.0.0.1:8080 https://www.youtube.com/
```

External host responses depend on network access.

## Configure rules

Edit `config.json` and restart the proxy to load changes:

```json
{
  "blocked_domains": ["testsafebrowsing.appspot.com"],
  "blocked_paths": ["/admin", "/private"],
  "blocked_methods": ["TRACE"]
}
```

Domain rules also match subdomains. Path rules match text anywhere in the URL path. Method rules compare HTTP method names without regard to case.

## Project files

- `main.py` runs the proxy and relays HTTP requests or HTTPS tunnels.
- `firewall.py` evaluates configured deny rules.
- `logger.py` writes timestamped decision records.
- `config.json` contains the deny rules.
- `README.md` explains the project and how to run it.
