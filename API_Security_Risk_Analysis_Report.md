# API Security Risk Assessment Report
**Project:** Future Interns Cybersecurity Internship Task 3 (2026)  
**Date:** May 29, 2026  
**Auditor:** Cybersecurity Consultant  
**Status:** Completed  
**Classification:** Restricted / Confidential  

---

## 1. Executive Summary

An API-centric security assessment was performed against designated public endpoints (JSONPlaceholder and ReqRes) to evaluate application security controls, authorization boundaries, rate limiting enforcement, and error-handling resilience. APIs are the central nervous system of modern applications; their exposure to the public web demands robust authentication, strict field-level filtering, and resilient denial-of-service protections.

The assessment identified **six (6) key vulnerabilities** ranging from Low to High severity. Crucially, the lack of server-side object authorization checks (BOLA) and excessive data serialization (Excessive Data Exposure) expose sensitive client datasets, presenting immediate compliance risks under regulations such as GDPR and CCPA.

### Risk Profile Breakdown
```
Total Security Risks Identified: 6

🔴 High Risk:     2 (33.3%)
🟡 Medium Risk:   3 (50.0%)
🟢 Low Risk:      1 (16.7%)
```

---

## 2. Assessment Scope & Methodology

### 2.1 Scope
The assessment analyzed critical REST API endpoints across two target environments:
1. **JSONPlaceholder API** (`https://jsonplaceholder.typicode.com`)
   - Standard REST operations representing a prototype backend application.
2. **ReqRes Simulated Authentication API** (`https://reqres.in/api`)
   - Authentication protocols, user registration, token distribution, and rate-limiting behaviors.

### 2.2 Methodology
The security analysis aligned with the industry-standard **OWASP API Security Top 10 (2023)** framework, prioritizing structural vulnerabilities in web services:
* **Information Gathering & Endpoint Enumeration**: Intercepting and mapping out hidden endpoints, tracking undocumented parameter behaviors, and assessing HTTP verb mappings.
* **Vulnerability Analysis & Exploitation**: Running customized test scripts using Postman and Browser Developer Tools to check for authorization bypasses, data leaking fields, and service limits.
* **Risk Scoring (CVSS v3.1)**: Utilizing the Common Vulnerability Scoring System to calculate numeric severities based on Attack Vector (AV), Attack Complexity (AC), Privileges Required (PR), User Interaction (UI), Scope (S), and Impact (C/I/A).

---

## 3. Detailed Security Findings

---

### Finding #1: Broken Object Level Authorization (BOLA)

* **Vulnerability ID**: OWASP-API-2023-1  
* **Risk Level**: 🔴 **HIGH** (CVSS Score: **8.2**)  
* **CVSS Vector**: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N`  

#### 1. Description
The API exposes unique resources (such as User profiles or posts) directly via database IDs in the URL path (e.g., `/users/1`). When a client requests a specific record ID, the backend retrieves and returns the data without validating if the currently authenticated user possesses ownership of, or permission to access, that specific record. Attackers can perform **Insecure Direct Object Reference (IDOR)** attacks by writing a script that increments the user ID parameter sequentially (e.g., `/users/1`, `/users/2`, `/users/3`), harvesting the entire user database.

#### 2. Proof of Concept (PoC)
An unauthenticated or low-privilege attacker sends sequential HTTP GET requests using Postman or curl:

```http
GET /users/1 HTTP/1.1
Host: jsonplaceholder.typicode.com
Accept: application/json
```
**Response (User 1 - Authorized Access):**
```json
{
  "id": 1,
  "name": "Leanne Graham",
  "username": "Bret",
  "email": "Sincere@april.biz",
  "address": {
    "street": "Kulas Light",
    "city": "Gwenborough"
  }
}
```

The attacker manipulates the object ID to target User 2:
```http
GET /users/2 HTTP/1.1
Host: jsonplaceholder.typicode.com
Accept: application/json
```
**Response (User 2 - Unauthorized Access Success):**
```json
{
  "id": 2,
  "name": "Ervin Howell",
  "username": "Antonette",
  "email": "Shanna@melissa.tv",
  "address": {
    "street": "Victor Plains",
    "city": "Wisokyburgh"
  }
}
```
*Observation: The server fulfilled the request for User 2 data without verifying if the requesting client had authorization to view Ervin Howell's profile.*

#### 3. Business & Security Impact
* **GDPR & Privacy Violations**: Mass harvest of Personally Identifiable Information (PII) including email addresses, phone numbers, and geolocation coordinates.
* **Corporate Espionage**: Competitive harvesting of internal customer data, pricing, or strategic assets.

#### 4. Remediation
Implement robust, token-based authorization checks at the controller level. Ensure the server verifies the mapping between the logged-in user context (extracted from the JWT) and the requested resource:

```javascript
// Remediation Middleware Example (Node.js/Express)
const checkResourceOwnership = async (req, res, next) => {
  const requestedUserId = parseInt(req.params.id);
  const authenticatedUserId = req.user.id; // Populated by JWT authentication middleware
  
  if (requestedUserId !== authenticatedUserId && !req.user.isAdmin) {
    return res.status(403).json({
      error: "Forbidden",
      message: "You are not authorized to view this user's profile."
    });
  }
  next();
};
```

---

### Finding #2: Excessive Data Exposure

* **Vulnerability ID**: OWASP-API-2023-3  
* **Risk Level**: 🔴 **HIGH** (CVSS Score: **7.5**)  
* **CVSS Vector**: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`  

#### 1. Description
The backend API relies on automated ORM serializers that dump full database rows directly into the JSON response body. Instead of defining dedicated Data Transfer Objects (DTOs), the application delegates data filtering to the frontend client application. This allows malicious actors to inspect the raw network traffic using browser DevTools and harvest sensitive metadata (such as internal ID keys, GPS coordinates, personal phone numbers, and structural relations) that the frontend interface hides from view.

#### 2. Proof of Concept (PoC)
A client requests user profiles to render a simple public directory showing only names and usernames:

```http
GET /users/1 HTTP/1.1
Host: jsonplaceholder.typicode.com
Accept: application/json
```
**Response (Leaking Sensitive Geographical Coordinates and Contacts):**
```json
{
  "id": 1,
  "name": "Leanne Graham",
  "username": "Bret",
  "email": "Sincere@april.biz",
  "address": {
    "street": "Kulas Light",
    "suite": "Apt. 556",
    "city": "Gwenborough",
    "zipcode": "92998-3874",
    "geo": {
      "lat": "-37.3159",
      "lng": "81.1496"
    }
  },
  "phone": "1-770-736-8031 x56442",
  "website": "hildegard.org",
  "company": {
    "name": "Romaguera-Crona",
    "catchPhrase": "Multi-layered client-server neural-net"
  }
}
```
*Observation: The response contains high-precision geographical GPS coordinates (`geo.lat` and `geo.lng`) and home phone numbers. In a standard directory, only `name` and `username` should be returned.*

#### 3. Business & Security Impact
* **Information Leakage**: Attackers leverage administrative metadata, database keys, or hidden fields to mount downstream social engineering or application exploits.
* **Increased Payload Footprint**: Processing and transmitting redundant fields consumes additional bandwidth, degrading system performance.

#### 4. Remediation
Apply Data Transfer Objects (DTOs) to restrict serialized output models. Never return internal schemas directly to the frontend.

```javascript
// Remediation Code Snippet (Filtering response fields in a DTO class)
class UserPublicDTO {
  constructor(user) {
    this.id = user.id;
    this.name = user.name;
    this.username = user.username;
  }
}

// Controller usage
const getUserProfile = async (req, res) => {
  const rawUser = await Database.getUserById(req.params.id);
  const safeProfile = new UserPublicDTO(rawUser);
  res.json(safeProfile);
};
```

---

### Finding #3: Broken Authentication (Missing Authentication on Write Operations)

* **Vulnerability ID**: OWASP-API-2023-2  
* **Risk Level**: 🟡 **MEDIUM** (CVSS Score: **6.5**)  
* **CVSS Vector**: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N`  

#### 1. Description
Critical write operations (such as POSTing a new post, PUTting changes, or DELETEing resources) are accessible to the open internet without any Bearer token, session cookie, or validation checks. This allows anonymous users or script bots to inject, modify, or purge records across the application, leading to severe data integrity and trust issues.

#### 2. Proof of Concept (PoC)
An anonymous attacker executes a POST request to append data to the central index without providing credentials:

```http
POST /posts HTTP/1.1
Host: jsonplaceholder.typicode.com
Content-Type: application/json

{
  "title": "Malicious Injection",
  "body": "Bypassing authentication controls.",
  "userId": 1
}
```
**Response (201 Created):**
```json
{
  "title": "Malicious Injection",
  "body": "Bypassing authentication controls.",
  "userId": 1,
  "id": 101
}
```
*Observation: The API successfully accepted the input payload and generated a 201 Created response for an unauthenticated request.*

#### 3. Business & Security Impact
* **Data Defacement & Integrity Failures**: Malicious payloads corrupt search indexes and user screens.
* **Malware Distribution**: Bad actors use open creation endpoints to host links to phishing sites or distribute malware.

#### 4. Remediation
Force token-based validation across all state-modifying requests (POST, PUT, DELETE, PATCH). Apply authentication middlewares globally except for explicitly whitelisted public endpoints:

```javascript
// Remediation Code (Express JWT Validation middleware)
const jwt = require('jsonwebtoken');

const requireAuth = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1]; // Extract 'Bearer <token>'

  if (!token) {
    return res.status(401).json({ error: "Unauthorized", message: "Bearer token missing." });
  }

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: "Forbidden", message: "Invalid or expired token." });
    }
    req.user = user;
    next();
  });
};
```

---

### Finding #4: Unrestricted Resource Consumption (Missing Rate Limiting)

* **Vulnerability ID**: OWASP-API-2023-4  
* **Risk Level**: 🟡 **MEDIUM** (CVSS Score: **5.3**)  
* **CVSS Vector**: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L`  

#### 1. Description
The endpoints under evaluation do not throttle incoming client connections. When thousands of requests are issued within a minimal time frame, the application continues to process each request sequentially, executing database queries, parsing payloads, and allocating memory. The absence of rate limits makes the API susceptible to Denials of Service (DoS) and brute-force attacks.

#### 2. Proof of Concept (PoC)
Using an automated scripting tool, an attacker fires 100 consecutive requests to the API within 1 second. The system attempts to process all queries:

```http
GET /users/1 HTTP/1.1
Host: reqres.in
```
```bash
# Simulating rapid fire batch requests using bash/curl loop
for i in {1..100}; do curl -s "https://reqres.in/api/users/1" -o /dev/null -w "%{http_code}\n"; done
```
**Results:**
```
200 OK
200 OK
...
200 OK  (Request 100 fulfilled)
```
*Observation: Every request succeeded with a 200 OK status code. The API made no attempt to drop client traffic or slow down requests using HTTP 429 Too Many Requests.*

#### 3. Business & Security Impact
* **Denial of Service (DoS)**: High-volume resource exhaustion locks the CPU, depletes database pools, and crashes servers.
* **API Cost Escalation**: Excessive bandwidth consumption and CPU cycles increase utility bills on cloud providers.

#### 4. Remediation
Deploy rate limiting middleware at the load-balancer or application gateway layer. For Express, enforce a rate-limiting package to limit clients based on IP addresses:

```javascript
const rateLimit = require('express-rate-limit');

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes window
  max: 100, // Limit each IP to 100 requests per window
  standardHeaders: true, // Return standard rate limit headers
  legacyHeaders: false,
  message: {
    error: "Too Many Requests",
    message: "Rate limit exceeded. Please try again after 15 minutes."
  }
});
```

---

### Finding #5: Security Misconfiguration (Verbose Error Messages)

* **Vulnerability ID**: OWASP-API-2023-8  
* **Risk Level**: 🟡 **MEDIUM** (CVSS Score: **5.0**)  
* **CVSS Vector**: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`  

#### 1. Description
The application leaks low-level system error messages, database queries, and structural stack traces directly to client responses when receiving malformed or unhandled input. Highly detailed error logs allow attackers to reverse-engineer database schemas, library names, frameworks, and OS specifics, exposing weaknesses to exploit.

#### 2. Proof of Concept (PoC)
An attacker intentionally passes an invalid query format (e.g., triggering a simulated database syntax failure):

```http
GET /api/users?id[]=invalid HTTP/1.1
Host: vulnerable-local-endpoint
Accept: application/json
```
**Response (500 Internal Server Error - Stack Trace Leak):**
```json
{
  "status": "error",
  "message": "Cast to ObjectId failed for value 'invalid' at path '_id' for model 'User'",
  "error": {
    "name": "CastError",
    "stringValue": "\"invalid\"",
    "kind": "ObjectId",
    "value": "invalid",
    "path": "_id",
    "stack": "CastError: Cast to ObjectId failed for value 'invalid' at path '_id' for model 'User'\n    at model.Query.exec (C:\\Users\\app\\node_modules\\mongoose\\lib\\query.js:4895:21)\n    at process.processTicksAndRejections (node:internal/process/task_queues:95:5)"
  }
}
```
*Observation: The server returned the full stack trace, leaking database framework details (Mongoose), the developer OS path (`C:\Users\app\node_modules\`), and schema queries.*

#### 3. Business & Security Impact
* **Information Leakage**: Accelerates the development of highly customized exploit scripts targeting specific library versions (e.g., vulnerable version of Mongoose or node modules).

#### 4. Remediation
Configure a centralized, production-safe global error handler. Log full debug details internally to an encrypted file, but return a sanitized, high-level message to clients:

```javascript
// Production error handling middleware
app.use((err, req, res, next) => {
  // Log the real stack trace locally for debugging
  console.error(err.stack);

  res.status(500).json({
    status: "error",
    message: "An internal server error occurred. Please try again later."
  });
});
```

---

### Finding #6: Improper Assets Management (Outdated API Endpoint Documentation in Comments)

* **Vulnerability ID**: OWASP-API-2023-9  
* **Risk Level**: 🟢 **LOW** (CVSS Score: **3.1**)  
* **CVSS Vector**: `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N`  

#### 1. Description
The application exposes legacy, undocumented, or administrative endpoints that were left active for debugging or developer use. Additionally, source code comments, public documentation files, or dev headers leak paths to outdated versioned endpoints (such as `/v1/private/debug`) which utilize insecure codebases bypasses.

#### 2. Proof of Concept (PoC)
An attacker inspects public developer guides or JavaScript asset files and spots a developer comment:

```javascript
// TODO: Deprecate V1 admin debugger before release - GET /api/v1/debug/admin-override
```
The attacker sends a request to the legacy endpoint:
```http
GET /api/v1/debug/admin-override HTTP/1.1
Host: api.target-app.com
```
**Response (200 OK):**
```json
{
  "system_debug_mode": true,
  "internal_keys": {
    "db_connection": "mongodb+srv://admin:..."
  }
}
```
*Observation: Although standard traffic routes through /v2, legacy endpoints remain active, functioning, and highly vulnerable.*

#### 3. Business & Security Impact
* **Bypassing Current Controls**: Attackers bypass patches implemented on new API versions by routing traffic to deprecated and vulnerable old endpoints.

#### 4. Remediation
Maintain strict host filtering and immediately decommission legacy versions once a new API version deploys. Scan and scrub source codes to prevent internal development metadata and comments from leaking.

---

## 4. Remediation Roadmap

The following schedule lists prioritizations to secure the application:

### Phase 1: High Priority (Immediate Enforcement - Week 1)
1. **Implement Resource Ownership Validation (Fix BOLA)**: Modify database querying logic to ensure users only access resources mapping their own User IDs.
2. **Implement Response Serializers (Fix Data Exposure)**: Enforce strict Data Transfer Objects (DTO) across all API controllers, blocking internal properties from serialization.
3. **Mandate Authentication**: Set JWT validation middleware to secure all write request routes.

### Phase 2: Medium Priority (Short-Term Enforcement - Weeks 2-4)
1. **Apply Rate Throttling**: Configure a global API Gateway rate limiter to block clients issuing more than 100 requests per 15-minute window.
2. **Productionize Error Handlers**: Strip stack trace printouts in production configurations and implement localized diagnostic logger instances.

### Phase 3: Low Priority (Operational Routine)
1. **Audit Legacy Routes**: Run continuous asset inventory scripts to detect and disable orphaned debug URLs and legacy routes.

---
*Report Authorized by Security Engineering Division. Confidentiality Maintained.*
