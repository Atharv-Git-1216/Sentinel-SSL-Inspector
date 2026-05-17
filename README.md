# 🛡️ Sentinel OS - Phase 8: SSL/TLS Inspector

**A high-performance Security Operations Center (SOC) microservice for active cryptographic reconnaissance and certificate grading.**

![UI Preview](https://img.shields.io/badge/UI-3D_Parallax_Glassmorphism-00ff66?style=for-the-badge)
![Backend](https://img.shields.io/badge/Backend-Python_Flask-3b82f6?style=for-the-badge)
![Network](https://img.shields.io/badge/Recon-Active_TCP%2FIP-ff2a2a?style=for-the-badge)

## 📌 Overview
The SSL/TLS Inspector is an isolated microservice module within the Sentinel OS architecture. Unlike passive OSINT tools, this engine utilizes **Active Reconnaissance**. It initiates raw TCP connections to target servers over Port 443, forces a TLS handshake, extracts the X.509 cryptographic certificate, and terminates the connection to grade the infrastructure's security posture—all without relying on third-party APIs.

## ⚙️ Architecture & Tech Stack
This module utilizes a decoupled frontend/backend microservice architecture:
* **Frontend Interface:** Pure HTML/CSS/JavaScript featuring a dynamic hexadecimal decryption boot sequence and a 3D parallax mouse-tracking UI.
* **Backend API:** Python/Flask server running independently on Port 5006.
* **Network Engine:** Python's native `socket` and `ssl` libraries for direct server interrogation.
* **External Integrations:** **NONE**. This tool runs entirely on local network physics and requires no API keys or third-party rate limits.

## 🚀 Local Installation & Setup

**1. Clone the repository and navigate to the module directory:**
```bash
git clone [https://github.com/your-username/sentinel-os.git](https://github.com/your-username/sentinel-os.git)
cd sentinel-phase8-ssl