import ssl
import socket
import datetime
from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

@app.route('/api/scan-ssl', methods=['POST'])
def scan_ssl():
    data = request.get_json()
    domain = data.get('domain')
    
    if not domain:
        return jsonify({"error": "No domain provided"}), 400

    # Clean the input (strip https:// and paths)
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0]

    try:
        # Create a secure context and connect to the target
        context = ssl.create_default_context()
        with socket.create_connection((clean_domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=clean_domain) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()

        # Extract X.509 Certificate Data
        issuer = dict(x[0] for x in cert['issuer']).get('organizationName', 'Unknown')
        subject = dict(x[0] for x in cert['subject']).get('commonName', 'Unknown')
        
        # Calculate Expiry
        not_after = datetime.datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
        days_left = (not_after - datetime.datetime.utcnow()).days

        # Grade the Certificate (Basic Heuristic)
        grade = "A"
        status_msg = "SECURE"
        
        if days_left < 30:
            grade = "C"
            status_msg = "EXPIRING SOON"
        if days_left < 0:
            grade = "F"
            status_msg = "EXPIRED"
        if version not in ["TLSv1.2", "TLSv1.3"]:
            grade = "F"
            status_msg = "OBSOLETE PROTOCOL"

        return jsonify({
            "status": "success",
            "domain": clean_domain,
            "issuer": issuer,
            "subject": subject,
            "version": version,
            "cipher": cipher[0],
            "days_left": days_left,
            "grade": grade,
            "status_msg": status_msg
        }), 200

    except socket.gaierror:
        return jsonify({"error": "DNS Resolution Failed. Invalid Domain.", "grade": "F"}), 404
    except socket.timeout:
        return jsonify({"error": "Connection Timed Out.", "grade": "F"}), 408
    except Exception as e:
        return jsonify({"error": "No valid SSL/TLS certificate found.", "grade": "F"}), 500

if __name__ == '__main__':
    print("🔒 Sentinel SSL Inspector live on port 5006...")
    app.run(host='0.0.0.0', port=5006)