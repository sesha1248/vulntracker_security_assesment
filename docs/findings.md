# Vulnerability Assessment Findings

## 1. Assessment Overview

The VulnTracker application was assessed using four security scanning tools:

| Assessment Area                            | Tool      | Report                         |
| ------------------------------------------ | --------- | ------------------------------ |
| Static Application Security Testing (SAST) | Bandit    | `reports/sast.bandit.json`     |
| Software Composition Analysis (SCA)        | pip-audit | `reports/sca.pip-audit.json`   |
| Container Image Security                   | Trivy     | `reports/container.trivy.json` |
| Infrastructure as Code (IaC)               | Checkov   | `reports/iac.checkov.json`     |

All scans were performed before remediation. The original JSON reports have been retained as baseline evidence.

## 2. SAST Findings – Bandit

**Scan target:** `app/`

Bandit reported four issues:

| Finding                            | Location             | Tool Severity | Observation                                           |
| ---------------------------------- | -------------------- | ------------- | ----------------------------------------------------- |
| B105 – Possible hardcoded password | `app/config.py:3`    | Low           | Hardcoded JWT signing key                             |
| B105 – Possible hardcoded password | `app/config.py:9`    | Low           | Hardcoded password value                              |
| B608 – Hardcoded SQL expression    | `app/database.py:23` | Medium        | SQL query constructed using string interpolation      |
| B105 – Possible hardcoded password | `app/main.py:179`    | Low           | `bearer` token-type identifier; likely false positive |

**Baseline summary:**

* Low: 3
* Medium: 1
* High: 0

**Security impact:**

Hardcoded credentials can expose sensitive authentication information. String-based SQL construction may introduce SQL injection risk if user-controlled input is not safely handled.

The `bearer` finding requires manual verification and should not be treated as a confirmed credential exposure.

## 3. SCA Findings – pip-audit

**Scan target:** `requirements.txt`

pip-audit reported 67 vulnerability records across 8 packages.

| Package          | Installed Version | Important Observation                     |
| ---------------- | ----------------- | ----------------------------------------- |
| FastAPI          | 0.104.1           | Framework vulnerability                   |
| python-jose      | 3.3.0             | JWT and token security advisories         |
| python-multipart | 0.0.6             | Multipart parser vulnerabilities          |
| cryptography     | 38.0.1            | Multiple cryptographic library advisories |
| pytest           | 7.4.3             | Test dependency vulnerability             |
| anyio            | 3.7.1             | Async library advisories                  |
| starlette        | 0.27.0            | Framework dependency vulnerabilities      |
| ecdsa            | 0.19.2            | Cryptographic implementation advisory     |

**Security impact:**

Outdated dependencies may expose the application to authentication weaknesses, denial of service, cryptographic weaknesses and other security issues.

The number of reported records includes repeated advisory entries. It should not be interpreted as 67 unique exploitable vulnerabilities.

## 4. Container Security Findings – Trivy

**Scan target:** `vulntracker-api:1.0`

Trivy identified vulnerabilities in both Python packages and operating-system packages included in the Docker image.

### 4.1 Python package findings

Trivy reported 48 Python package vulnerability records.

| Severity  |  Count |
| --------- | -----: |
| Critical  |      3 |
| High      |     17 |
| Medium    |     18 |
| Low       |     10 |
| Unknown   |      0 |
| **Total** | **48** |

Notable findings include:

* `python-jose`: Critical algorithm-confusion advisory.
* `anyio`: Critical TLS certificate spoofing advisory.
* `cryptography`: Multiple high-severity cryptographic advisories.
* `ecdsa`: High-severity Minerva attack advisory.
* `python-multipart`: Multiple parser vulnerabilities.
* `starlette`: Multiple web framework vulnerabilities.

### 4.2 Operating-system package findings

Trivy also identified vulnerabilities in Debian operating-system packages, including OpenSSL, Perl, zlib, util-linux, tar and other system components.

Examples include:

* Critical Perl and zlib findings.
* High-severity util-linux findings.
* Multiple OpenSSL advisories.

The complete package-level evidence and remediation versions are retained in `reports/container.trivy.json`.

**Security impact:**

Vulnerable base-image packages increase the attack surface of the deployed application, independently of the Python dependency vulnerabilities.

## 5. Infrastructure as Code Findings – Checkov

**Scan target:** `helm/vulntracker-api`

**Tool version:** 3.4.14

| Result         | Count |
| -------------- | ----: |
| Passed checks  |    84 |
| Failed checks  |     8 |
| Skipped checks |     0 |

### 5.1 Failed security checks

| Check ID   | Finding                                                | Affected Resource |
| ---------- | ------------------------------------------------------ | ----------------- |
| CKV_K8S_21 | Default namespace used                                 | Deployment        |
| CKV_K8S_21 | Default namespace used                                 | Service           |
| CKV_K8S_21 | Default namespace used                                 | ServiceAccount    |
| CKV_K8S_43 | Container image does not use digest                    | Deployment        |
| CKV_K8S_15 | Image pull policy is not Always                        | Deployment        |
| CKV_K8S_35 | Secret supplied through environment variable           | Deployment        |
| CKV_K8S_38 | Service account token mounting not explicitly disabled | Deployment        |
| CKV2_K8S_6 | Workload has no associated NetworkPolicy               | Pod               |

### 5.2 Existing security controls

The following controls passed Checkov checks:

* Containers run as non-root.
* Privilege escalation is disabled.
* Container capabilities are restricted.
* Read-only root filesystem is configured.
* CPU and memory requests and limits are defined.
* Liveness and readiness probes are configured.
* Pod and container security contexts are configured.
* Seccomp profile is configured.

**Security impact:**

The failed checks indicate opportunities to strengthen Kubernetes workload isolation, image integrity, secret handling and network access restrictions.

## 6. Baseline Assessment Summary

| Assessment | Baseline Result                                                         |
| ---------- | ----------------------------------------------------------------------- |
| SAST       | 3 Low and 1 Medium finding                                              |
| SCA        | 67 vulnerability records across 8 packages                              |
| Container  | 48 Python package vulnerability records, plus operating-system findings |
| IaC        | 84 passed, 8 failed, 0 skipped                                          |

The results identify security improvement opportunities across application code, third-party dependencies, the container image and Kubernetes deployment configuration.

## 7. Remediation Approach

The remediation phase will prioritise:

1. Removing hardcoded credentials and strengthening JWT signing configuration.
2. Addressing SQL injection risk through parameterised queries.
3. Upgrading vulnerable authentication, cryptographic and web framework dependencies while maintaining compatibility.
4. Updating vulnerable operating-system packages in the container image.
5. Strengthening Kubernetes namespace isolation, image integrity, secret handling and network policies.

After remediation, all applicable scans will be repeated. Original baseline reports will remain unchanged, and post-remediation reports will be retained separately.
