# AWS CIS Benchmark Security Auditor

A lightweight, custom AWS security posture auditing tool built from scratch in Python. Designed as a personal hands-on learning project to gain deep technical insight into AWS infrastructure security, CIS Benchmark enforcement, and low-level boto3 API mechanics.

> Note: All application logic, custom wrapper engines, and auditing scripts in this repository were written completely by hand without high-level automated security frameworks or third-party wrappers to ensure full technical mastery of the underlying AWS API structures.

---

## 🛠️ Project Scope & Architecture

The tool audits local/emulated AWS environments (e.g., Floci, LocalStack) or live accounts against standard CIS AWS Foundations Benchmarks:

- IAM & Authentication: Enforces password policy standards (CIS 1.5–1.11) and checks IAM access key rotation/age (CIS 1.4).
- Access Management: Parses inline and attached user policy JSON documents to detect overly permissive administrative access (_:_ on Allow effects) (CIS 1.16/1.22).
- Storage (S3): Inspects bucket-level Public Access Block configurations (CIS 2.1.5) and checks for default Server-Side Encryption (SSE) enforcement (CIS 2.1.1).
- Networking (EC2): Scans Security Group ingress rules to flag unrestricted inbound access (0.0.0.0/0 or ::/0) on management ports like SSH (22) and RDP (3389) across TCP/UDP protocols (CIS 5.2).

---

## 📁 Repository Structure

.
├── aws_engine.py # Custom boto3 wrapper handling AWS API calls and error catching
├── security_check.py # Core audit logic implementing CIS policy checks
├── seeding.py # Environment generator to seed vulnerable/compliant AWS resources
└── README.md

---

## 🚀 Quick Start

### 1. Requirements

- Python 3.10+
- boto3 and botocore
- A running AWS emulator (such as Floci or LocalStack) or configured AWS CLI credentials.

### 2. Run the Audit

1. Start your emulator service (e.g., via `docker compose up -d` for Floci on port 4566).
2. Seed test resources into the environment:
   python seeding.py
3. Execute the security auditor:
   python security_check.py

---

## 🔒 Disclaimer

This tool is built strictly for educational, testing, and security research purposes in isolated or sandbox environments.
