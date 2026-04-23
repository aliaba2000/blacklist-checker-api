from flask import Flask, request, jsonify
import dns.resolver
import dns.exception
import os
import datetime

app = Flask(__name__)
API_KEY = os.environ.get('API_KEY', '')

# Listy DNSBL dla IP
IP_BLACKLISTS = [
    'zen.spamhaus.org',
    'bl.spamcop.net',
    'dnsbl.sorbs.net',
    'b.barracudacentral.org',
    'dnsbl-1.uceprotect.net',
    'psbl.surriel.com',
    'ix.dnsbl.manitu.net',
    'dnsbl-2.uceprotect.net',
    'spam.dnsbl.sorbs.net',
    'cbl.abuseat.org',
]

# Listy RHSBL dla domen
DOMAIN_BLACKLISTS = [
    'dbl.spamhaus.org',
    'rhsbl.sorbs.net',
    'multi.surbl.org',
    'black.uribl.com',
    'dbl.nordspam.com',
]

@app.before_request
def check_api_key():
    if request.path == '/':
        return
    key = request.args.get('key') or request.headers.get('X-API-Key')
    if not API_KEY or key != API_KEY:
        return jsonify({"error": "Unauthorized"}), 401

def check_dnsbl(query, blacklist):
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 3
        resolver.lifetime = 3
        answers = resolver.resolve(f"{query}.{blacklist}", 'A')
        results = [str(r) for r in answers]
        # spróbuj pobrać TXT z opisem
        try:
            txt = resolver.resolve(f"{query}.{blacklist}", 'TXT')
            reason = str(txt[0]).strip('"')
        except Exception:
            reason = ""
        return {"listed": True, "addresses": results, "reason": reason}
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return {"listed": False}
    except dns.exception.Timeout:
        return {"listed": None, "error": "timeout"}
    except Exception as e:
        return {"listed": None, "error": str(e)}

def reverse_ip(ip):
    parts = ip.strip().split('.')
    if len(parts) != 4:
        return None
    return '.'.join(reversed(parts))

@app.route('/')
def index():
    return jsonify({
        "service": "Blacklist Checker API",
        "endpoints": {
            "/check": {
                "ip": "Sprawdź IP na listach DNSBL — /check?ip=1.2.3.4&key=KLUCZ",
                "domain": "Sprawdź domenę na listach RHSBL — /check?domain=example.com&key=KLUCZ"
            }
        }
    })

@app.route('/check')
def check():
    ip = request.args.get('ip')
    domain = request.args.get('domain')

    if not ip and not domain:
        return jsonify({"error": "Podaj parametr 'ip' lub 'domain'"}), 400

    if ip and domain:
        return jsonify({"error": "Podaj tylko jeden parametr: 'ip' lub 'domain'"}), 400

    checked_at = datetime.datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')

    if ip:
        reversed_ip = reverse_ip(ip)
        if not reversed_ip:
            return jsonify({"error": f"Nieprawidłowy adres IP: {ip}"}), 400

        results = {}
        listed_count = 0
        for bl in IP_BLACKLISTS:
            result = check_dnsbl(reversed_ip, bl)
            results[bl] = result
            if result.get('listed') is True:
                listed_count += 1

        return jsonify({
            "type": "ip",
            "query": ip,
            "checked_at": checked_at,
            "listed_count": listed_count,
            "total_checked": len(IP_BLACKLISTS),
            "blacklists": results
        })

    if domain:
        results = {}
        listed_count = 0
        for bl in DOMAIN_BLACKLISTS:
            result = check_dnsbl(domain, bl)
            results[bl] = result
            if result.get('listed') is True:
                listed_count += 1

        return jsonify({
            "type": "domain",
            "query": domain,
            "checked_at": checked_at,
            "listed_count": listed_count,
            "total_checked": len(DOMAIN_BLACKLISTS),
            "blacklists": results
        })

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port)
