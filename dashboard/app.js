/**
 * @file app.js
 * @description Main client-side SeOps Interactive HUD application logic. Handles:
 * 1. Real-time CVSS v3.1 mathematical calculations, gauges, and vector generators.
 * 2. Vulnerability Exploitation & Patch Simulator console, with loading state models and side-by-side Express diff snippets.
 * 3. File download interfaces.
 * 
 * Part of Future Interns Cybersecurity Internship Task 3 (2026).
 */

// ==========================================================================
// 1. DATA STORES: SECURITY PROFILE SCHEMAS
// ==========================================================================
const VULNERABILITY_PROFILES = {
  bola: {
    title: "Broken Object Level Authorization (BOLA)",
    severityText: "HIGH (CVSS 8.2)",
    severityClass: "badge-high",
    desc: "Allows attackers to query resources belonging to another user context by altering the object identifiers (e.g. user IDs) in requests due to missing owner-resource validation. Tested using path parameter manipulations.",
    curlCommand: 'curl -X GET "https://api.system.local/users/2"',
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    vulnResponseHeader: "HTTP/1.1 200 OK",
    vulnResponseClass: "res-success",
    vulnResponseBody: JSON.stringify({
      id: 2,
      name: "Ervin Howell",
      username: "Antonette",
      email: "Shanna@melissa.tv",
      address: {
        street: "Victor Plains",
        suite: "Suite 879",
        city: "Wisokyburgh",
        zipcode: "90566-7771",
        geo: { lat: "-43.9509", lng: "-34.4618" }
      },
      phone: "010-692-6593 x09125",
      website: "anastasia.net",
      company: {
        name: "Deckow-Crist",
        catchPhrase: "Proactive didactic contingency"
      }
    }, null, 2),
    patchedResponseHeader: "HTTP/1.1 403 Forbidden",
    patchedResponseClass: "res-fail",
    patchedResponseBody: JSON.stringify({
      success: false,
      error: "Forbidden",
      message: "Access Denied. You are not authorized to view User ID 2 details."
    }, null, 2),
    vulnCode: `// Vulnerable Controller: Bypasses owner-to-resource integrity mapping
app.get('/users/:id', async (req, res) => {
  const userId = req.params.id;
  // Fetches resource matching database ID without authorization controls!
  const user = await Database.findUserById(userId);
  
  res.status(200).json(user);
});`,
    patchedCode: `// Patched Controller: Resolves BOLA (Broken Object Level Authorization)
const { authenticateToken } = require('./middleware/auth');

app.get('/users/:id', authenticateToken, async (req, res) => {
  const requestedUserId = parseInt(req.params.id);
  const authenticatedUserId = req.user.id; // Populated by JWT authentication

  // Strict Resource Authorization Validation check
  if (requestedUserId !== authenticatedUserId && req.user.role !== 'admin') {
    return res.status(403).json({
      success: false,
      error: "Forbidden",
      message: "Access Denied. You are not authorized to view User ID " + requestedUserId + " details."
    });
  }

  const user = await Database.findUserById(requestedUserId);
  res.status(200).json(user);
});`
  },
  exposure: {
    title: "Excessive Data Exposure",
    severityText: "HIGH (CVSS 7.5)",
    severityClass: "badge-high",
    desc: "The API endpoint serializes full database records (including sensitive addresses, GPS coords, and company IDs) directly to standard users, relying on frontend layers to hide properties.",
    curlCommand: 'curl -X GET "https://api.system.local/users/1"',
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    vulnResponseHeader: "HTTP/1.1 200 OK",
    vulnResponseClass: "res-success",
    vulnResponseBody: JSON.stringify({
      id: 1,
      name: "Leanne Graham",
      username: "Bret",
      email: "Sincere@april.biz",
      ssn_hash: "sha256$e10adc3949ba59abbe56e057f20f883e", // Leaked internal hash!
      salary_grade: "Band-E", // Leaked admin metadata!
      address: {
        street: "Kulas Light",
        geo: { lat: "-37.3159", lng: "81.1496" } // Geolocation GPS exposed
      },
      phone: "1-770-736-8031 x56442"
    }, null, 2),
    patchedResponseHeader: "HTTP/1.1 200 OK",
    patchedResponseClass: "res-success",
    patchedResponseBody: JSON.stringify({
      id: 1,
      name: "Leanne Graham",
      username: "Bret" // Strictly filtered public profile object!
    }, null, 2),
    vulnCode: `// Vulnerable Controller: Automatically serializes raw DB objects
app.get('/users/:id', async (req, res) => {
  const user = await Database.findUserById(req.params.id);
  // Dumps full row (including passwords, geolocations, and salts)
  res.status(200).json(user);
});`,
    patchedCode: `// Patched: Resolves Excessive Data Exposure via strict DTO structures
class UserPublicDTO {
  constructor(user) {
    this.id = user.id;
    this.name = user.name;
    this.username = user.username;
  }
}

app.get('/users/:id', async (req, res) => {
  const rawUser = await Database.findUserById(req.params.id);
  if (!rawUser) return res.status(404).json({ error: "Not Found" });
  
  // Transform raw models into sanitized DTOs before dispatching
  const safeProfile = new UserPublicDTO(rawUser);
  res.status(200).json(safeProfile);
});`
  },
  auth: {
    title: "Missing API Authentication",
    severityText: "MEDIUM (CVSS 6.5)",
    severityClass: "badge-medium",
    desc: "Critical creation, deletion, or updating endpoints (POST /posts) accept requests from unauthenticated public sources, bypass authentication headers check entirely.",
    curlCommand: 'curl -X POST "https://api.system.local/posts" -d \'{"title":"Probe"}\'',
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
    vulnResponseHeader: "HTTP/1.1 201 Created",
    vulnResponseClass: "res-success",
    vulnResponseBody: JSON.stringify({
      title: "Security Audit Insertion Test",
      body: "Injecting data without credentials.",
      userId: 1,
      id: 101
    }, null, 2),
    patchedResponseHeader: "HTTP/1.1 401 Unauthorized",
    patchedResponseClass: "res-fail",
    patchedResponseBody: JSON.stringify({
      success: false,
      error: "Unauthorized",
      message: "Access Denied. Bearer token missing in HTTP headers."
    }, null, 2),
    vulnCode: `// Vulnerable: Action route is exposed to the open internet
app.post('/posts', async (req, res) => {
  const newPost = await Database.createNewPost(req.body);
  res.status(201).json(newPost);
});`,
    patchedCode: `// Patched Controller: Secure Modifying Route via global Auth checks
const { authenticateToken } = require('./middleware/auth');

// Mandate token verification before controller execution
app.post('/posts', authenticateToken, async (req, res) => {
  // Secured: req.user contains authenticated JWT payload details
  const postData = {
    ...req.body,
    userId: req.user.id
  };
  
  const newPost = await Database.createNewPost(postData);
  res.status(201).json(newPost);
});`
  },
  rate: {
    title: "Missing Rate Throttling / Limiting",
    severityText: "MEDIUM (CVSS 5.3)",
    severityClass: "badge-medium",
    desc: "Authentication gates or sensitive lookup routes do not restrict the rate of incoming connections, exposing the system to denial of service (DoS) and automated credentials spraying.",
    curlCommand: 'for i in {1..50}; do curl -s "https://api.system.local/login"; done',
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    vulnResponseHeader: "HTTP/1.1 200 OK (Attempt 50)",
    vulnResponseClass: "res-success",
    vulnResponseBody: JSON.stringify({
      success: true,
      message: "Query processed. No limits checked.",
      total_requests_processed: 50
    }, null, 2),
    patchedResponseHeader: "HTTP/1.1 429 Too Many Requests (Attempt 6)",
    patchedResponseClass: "res-fail",
    patchedResponseBody: JSON.stringify({
      success: false,
      error: "Too Many Requests",
      message: "API request threshold exceeded. Please retry after 60s.",
      retryAfter: "60s"
    }, null, 2),
    vulnCode: `// Vulnerable Controller: Bypasses access limit throttling
app.post('/login', async (req, res) => {
  // Allows infinite sequential brute-force attempts!
  const loginResult = await AuthService.verify(req.body);
  res.status(200).json(loginResult);
});`,
    patchedCode: `// Patched: Integrates custom sliding-window Throttling middleware
const rateLimit = require('express-rate-limit');

const loginLimiter = rateLimit({
  windowMs: 1 * 60 * 1000, // 1 minute window
  max: 5, // Limit clients to 5 requests per windowMs
  message: {
    success: false,
    error: "Too Many Requests",
    message: "Rate limit exceeded. Please retry after 1 minute."
  }
});

// Attach throttling rules directly to authentication endpoints
app.post('/login', loginLimiter, async (req, res) => {
  const loginResult = await AuthService.verify(req.body);
  res.status(200).json(loginResult);
});`
  },
  error: {
    title: "Verbose System Error Leaks",
    severityText: "MEDIUM (CVSS 5.0)",
    severityClass: "badge-medium",
    desc: "Malicious queries trigger global server failures. Low-level schema traces and framework stack lines are returned directly to the client instead of generic logs.",
    curlCommand: 'curl -X GET "https://api.system.local/users?id[]=invalid"',
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    vulnResponseHeader: "HTTP/1.1 500 Internal Server Error",
    vulnResponseClass: "res-fail",
    vulnResponseBody: JSON.stringify({
      status: "error",
      message: "Cast to ObjectId failed for value 'invalid' at path '_id'",
      error: {
        name: "CastError",
        stack: "CastError: Cast to ObjectId failed for value 'invalid'\n   at Mongoose.Query.exec(C:\\Users\\app\\node_modules\\mongoose\\query.js:489)\n   at processTicksAndRejections(node:internal/process/task_queues:95:5)"
      }
    }, null, 2),
    patchedResponseHeader: "HTTP/1.1 500 Internal Server Error",
    patchedResponseClass: "res-fail",
    patchedResponseBody: JSON.stringify({
      success: false,
      error: "Internal Server Error",
      message: "An internal database transaction error occurred. Please try again later."
    }, null, 2),
    vulnCode: `// Vulnerable Controller: Sends raw error logs directly to clients
app.get('/users', async (req, res) => {
  try {
    const users = await Database.queryUsers(req.query);
    res.status(200).json(users);
  } catch (error) {
    // SECURITY RISK: Leaks db drivers details and local paths stack traces!
    res.status(500).json({ status: "error", error: error });
  }
});`,
    patchedCode: `// Patched Controller: Secure Global Exception Handling middleware
// Controller stays clean
app.get('/users', async (req, res, next) => {
  try {
    const users = await Database.queryUsers(req.query);
    res.status(200).json(users);
  } catch (error) {
    next(error); // Delegate error stack to centralized handler
  }
});

// Centralized error interceptor configuration (loaded last)
app.use((err, req, res, next) => {
  // Log real trace locally for developer review
  console.error(err.stack);

  // Send generic, sanitized HTTP responses to public clients
  res.status(500).json({
    success: false,
    error: "Internal Server Error",
    message: "An internal database transaction error occurred. Please try again later."
  });
});`
  },
  asset: {
    title: "Improper Assets Management",
    severityText: "LOW (CVSS 3.1)",
    severityClass: "badge-low",
    desc: "Exposing legacy API versions, inactive routes, or admin debugger comments left active for testing purposes inside modern application code bases.",
    curlCommand: 'curl -X GET "https://api.system.local/api/v1/debug/admin-override"',
    cvssVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    vulnResponseHeader: "HTTP/1.1 200 OK",
    vulnResponseClass: "res-success",
    vulnResponseBody: JSON.stringify({
      system_debug_mode: true,
      internal_keys: {
        db_connection: "mongodb+srv://admin:cyberGuard2026@cluster0.db.local/prod"
      }
    }, null, 2),
    patchedResponseHeader: "HTTP/1.1 404 Not Found",
    patchedResponseClass: "res-fail",
    patchedResponseBody: JSON.stringify({
      success: false,
      error: "Not Found",
      message: "The requested endpoint is decommissioned or private."
    }, null, 2),
    vulnCode: `// Vulnerable: Retaining obsolete debugger gates in staging
app.get('/api/v1/debug/admin-override', async (req, res) => {
  // Kept active for rapid database audits. 
  // TODO: Deprecate V1 admin debugger before release.
  res.status(200).json({ system_debug_mode: true, db_key: "..." });
});`,
    patchedCode: `// Patched: Clean deprecation routine and route whitelist blocking
// 1. Remove debugging routes completely from production controllers.
// 2. Add structural host gateway filters to drop obsolete endpoints:
app.use('/api/v1/debug/*', (req, res) => {
  res.status(404).json({
    success: false,
    error: "Not Found",
    message: "The requested endpoint is decommissioned or private."
  });
});`
  }
};

// State Variables
let currentVulnId = 'bola';
let isPatched = false;
let activeCodeTab = 'vuln'; // 'vuln' or 'patch'
const patchedStates = {
  bola: false,
  exposure: false,
  auth: false,
  rate: false,
  error: false,
  asset: false
};

// DOM Elements
const vulnSelectorItems = document.querySelectorAll('#vuln-selector .vuln-item');
const sandboxTitle = document.getElementById('sandbox-title');
const sandboxSeverity = document.getElementById('sandbox-severity');
const sandboxDesc = document.getElementById('sandbox-desc');
const patchSwitch = document.getElementById('patch-switch');
const patchStatusText = document.getElementById('patch-status-text');
const terminalCommand = document.getElementById('terminal-command');
const responseStatus = document.getElementById('response-status');
const terminalResponseBody = document.getElementById('terminal-response-body');
const terminalLoader = document.getElementById('terminal-loader');
const terminalResponseContainer = document.getElementById('terminal-response-container');
const btnFireExploit = document.getElementById('btn-fire-exploit');
const btnTabVuln = document.getElementById('btn-tab-vuln');
const btnTabPatch = document.getElementById('btn-tab-patch');
const codeDiffContent = document.getElementById('code-diff-content');

// ==========================================================================
// 2. EXPLOIT SIMULATOR ENGINE LOGIC
// ==========================================================================

// Switch active vulnerability profiles
function loadVulnerabilityProfile(vulnId) {
  currentVulnId = vulnId;
  const profile = VULNERABILITY_PROFILES[vulnId];
  
  // Render descriptions
  sandboxTitle.textContent = profile.title;
  sandboxSeverity.textContent = profile.severityText;
  
  // Severity classes matching badges
  sandboxSeverity.className = 'threat-badge-large';
  if (vulnId === 'bola' || vulnId === 'exposure') {
    sandboxSeverity.classList.add('badge-high');
  } else if (vulnId === 'asset') {
    sandboxSeverity.classList.add('badge-low');
  } else {
    sandboxSeverity.classList.add('badge-medium');
  }
  
  sandboxDesc.textContent = profile.desc;
  terminalCommand.textContent = profile.curlCommand;
  
  // Clear terminal response until fired again
  terminalResponseContainer.style.display = 'none';
  
  // Load specific patch state for this vulnerability
  isPatched = patchedStates[vulnId];
  patchSwitch.checked = isPatched;
  updatePatchUI();

  // Highlight active row in Corporate Risk Registry
  document.querySelectorAll('.registry-table tr').forEach(row => row.classList.remove('active-row'));
  const activeRow = document.getElementById(`row-${vulnId}`);
  if (activeRow) {
    activeRow.classList.add('active-row');
  }
}

// Update Patch Switch GUI and Dynamic Table Status
function updatePatchUI() {
  if (isPatched) {
    patchStatusText.textContent = "PROTECTED";
    patchStatusText.className = "toggle-status-label status-patched";
    btnFireExploit.textContent = "SIMULATE SECURE REQUEST";
    btnFireExploit.className = "btn btn-exploit btn-secure";
    
    // Automatically swap code diff panels to secure version
    activeCodeTab = 'patch';
    btnTabVuln.classList.remove('active');
    btnTabPatch.classList.add('active');
  } else {
    patchStatusText.textContent = "UNPROTECTED";
    patchStatusText.className = "toggle-status-label status-vuln";
    btnFireExploit.textContent = "SIMULATE EXPLOIT ATTACK";
    btnFireExploit.className = "btn btn-exploit";
    
    // Automatically swap code diff panels back to vulnerable version
    activeCodeTab = 'vuln';
    btnTabVuln.classList.add('active');
    btnTabPatch.classList.remove('active');
  }
  
  // Update Risk Registry Table status badge dynamically
  const statusBadge = document.getElementById(`status-${currentVulnId}`);
  if (statusBadge) {
    if (isPatched) {
      statusBadge.textContent = "MITIGATED";
      statusBadge.className = "status-badge state-mitigated";
    } else {
      statusBadge.textContent = "OPEN";
      statusBadge.className = "status-badge state-open";
    }
  }
  
  renderCodePane();
}

// Render selected Express code examples
function renderCodePane() {
  const profile = VULNERABILITY_PROFILES[currentVulnId];
  if (activeCodeTab === 'vuln') {
    codeDiffContent.textContent = profile.vulnCode;
    codeDiffContent.style.color = '#fca5a5'; // Soft corporate red
  } else {
    codeDiffContent.textContent = profile.patchedCode;
    codeDiffContent.style.color = '#86efac'; // Soft corporate green
  }
}

// Simulate Network transaction request
function runSimulation() {
  terminalResponseContainer.style.display = 'none';
  terminalLoader.style.display = 'flex';
  btnFireExploit.disabled = true;
  
  const profile = VULNERABILITY_PROFILES[currentVulnId];

  setTimeout(() => {
    terminalLoader.style.display = 'none';
    terminalResponseContainer.style.display = 'flex';
    btnFireExploit.disabled = false;

    if (isPatched) {
      // Patched State
      responseStatus.textContent = profile.patchedResponseHeader;
      responseStatus.className = profile.patchedResponseClass;
      terminalResponseBody.textContent = profile.patchedResponseBody;
      
      // Soft corporate green for patched responses
      terminalResponseBody.style.color = '#a7f3d0';
    } else {
      // Vulnerable State
      responseStatus.textContent = profile.vulnResponseHeader;
      responseStatus.className = profile.vulnResponseClass;
      terminalResponseBody.textContent = profile.vulnResponseBody;
      
      // Soft corporate red for vulnerable responses
      terminalResponseBody.style.color = '#fca5a5';
    }
  }, 750); // Small delay to create high-fidelity terminal execution simulation
}

// Event Listeners for Sandbox Dashboard controls
vulnSelectorItems.forEach(item => {
  item.addEventListener('click', () => {
    // Update active list elements styling
    vulnSelectorItems.forEach(i => i.classList.remove('active'));
    item.classList.add('active');
    
    loadVulnerabilityProfile(item.getAttribute('data-vuln'));
  });
});

patchSwitch.addEventListener('change', (e) => {
  isPatched = e.target.checked;
  patchedStates[currentVulnId] = isPatched;
  updatePatchUI();
  
  // Automatically trigger new terminal simulations for instant visual feedback!
  runSimulation();
});

btnFireExploit.addEventListener('click', runSimulation);

btnTabVuln.addEventListener('click', () => {
  activeCodeTab = 'vuln';
  btnTabVuln.classList.add('active');
  btnTabPatch.classList.remove('active');
  renderCodePane();
});

btnTabPatch.addEventListener('click', () => {
  activeCodeTab = 'patch';
  btnTabVuln.classList.remove('active');
  btnTabPatch.classList.add('active');
  renderCodePane();
});


// ==========================================================================
// 3. INTERACTIVE CVSS v3.1 CALCULATOR MATHEMATICS
// ==========================================================================

const CVSS_METRICS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.20 },
  AC: { L: 0.77, H: 0.44 },
  PR: {
    // PR values vary depending on the Scope (S) variable!
    U: { N: 0.85, L: 0.62, H: 0.27 },
    C: { N: 0.85, L: 0.68, H: 0.50 }
  },
  UI: { N: 0.85, R: 0.62 },
  C: { H: 0.56, L: 0.22, N: 0.00 },
  I: { H: 0.56, L: 0.22, N: 0.00 },
  A: { H: 0.56, L: 0.22, N: 0.00 }
};

// Store selected active metrics state
const selectedCVSS = {
  AV: 'N',
  AC: 'L',
  PR: 'N',
  UI: 'N',
  S: 'U',
  C: 'H',
  I: 'L',
  A: 'N'
};

const segmentButtons = document.querySelectorAll('.segmented-control button');
const calcScoreText = document.getElementById('calc-score');
const calcSeverityBadge = document.getElementById('calc-severity');
const calcVectorText = document.getElementById('calc-vector');
const gaugeFill = document.getElementById('gauge-fill');
const btnCopyVector = document.getElementById('btn-copy-vector');

// Bind calculator segmented buttons click event handlers
segmentButtons.forEach(btn => {
  btn.addEventListener('click', () => {
    const parentControl = btn.parentElement;
    const metricName = parentControl.getAttribute('data-metric') || parentControl.getAttribute('data-scope');
    
    // Toggle active segment classes
    parentControl.querySelectorAll('button').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    
    // Record new state
    const metricVal = btn.getAttribute('data-val') || btn.getAttribute('data-scope-val');
    if (parentControl.hasAttribute('data-metric')) {
      selectedCVSS[metricName] = metricVal;
    } else {
      selectedCVSS['S'] = btn.getAttribute('data-val'); // Handle special scope selector
    }
    
    // Recalculate
    calculateCVSS();
  });
});

// Copy vector code clipboards helper
btnCopyVector.addEventListener('click', () => {
  navigator.clipboard.writeText(calcVectorText.textContent).then(() => {
    btnCopyVector.textContent = '✔';
    setTimeout(() => { btnCopyVector.textContent = '📋'; }, 1500);
  });
});

// Round CVSS metrics according to specification (ceil to 1 decimal place)
function roundUp1Decimal(num) {
  const intVal = Math.round(num * 100000);
  if (intVal % 10000 === 0) {
    return (intVal / 100000).toFixed(1);
  }
  return (Math.ceil(num * 10) / 10).toFixed(1);
}

// Compute CVSS 3.1 score mathematically
function calculateCVSS() {
  const { AV, AC, PR, UI, S, C, I, A } = selectedCVSS;
  
  // 1. Resolve factor numerical coefficients
  const avWeight = CVSS_METRICS.AV[AV];
  const acWeight = CVSS_METRICS.AC[AC];
  const uiWeight = CVSS_METRICS.UI[UI];
  
  // PR weight is scope dependent
  const prWeight = CVSS_METRICS.PR[S][PR];
  
  const cWeight = CVSS_METRICS.C[C];
  const iWeight = CVSS_METRICS.I[I];
  const aWeight = CVSS_METRICS.A[A];

  // 2. Impact Sub-Score (ISS) Calculations
  const iss = 1 - ((1 - cWeight) * (1 - iWeight) * (1 - aWeight));
  
  let impactScore;
  if (S === 'U') {
    impactScore = 6.42 * iss;
  } else {
    // Changed scope formula
    impactScore = 7.52 * (iss - 0.029) - 3.25 * Math.pow((iss - 0.02), 15);
  }

  // 3. Exploitability calculations
  const exploitabilityScore = 8.22 * avWeight * acWeight * prWeight * uiWeight;

  // 4. Final Base Score resolution
  let baseScore = 0;
  if (iss > 0) {
    if (S === 'U') {
      baseScore = Math.min((impactScore + exploitabilityScore), 10);
    } else {
      baseScore = Math.min(1.08 * (impactScore + exploitabilityScore), 10);
    }
    baseScore = parseFloat(roundUp1Decimal(baseScore));
  }

  // 5. Update vector string
  const vector = `CVSS:3.1/AV:${AV}/AC:${AC}/PR:${PR}/UI:${UI}/S:${S}/C:${C}/I:${I}/A:${A}`;
  calcVectorText.textContent = vector;

  // 6. Update GUI views
  calcScoreText.textContent = baseScore.toFixed(1);
  updateGauge(baseScore);
}

// SVG stroke calculation variables
function updateGauge(score) {
  // Max SVG dasharray is 282.7 (representing full 360 circle outline of r=45)
  // Base calculation offsets
  const maxDash = 282.7;
  const offset = maxDash - (maxDash * score / 10);
  gaugeFill.style.strokeDashoffset = offset;

  // Recolor fill metrics and update severities labels
  let severityLabel = 'NONE';
  let severityClass = 'badge-low';
  let themeColor = 'var(--status-low)';

  if (score >= 0.1 && score <= 3.9) {
    severityLabel = 'LOW';
    severityClass = 'badge-low';
    themeColor = 'var(--status-low)';
  } else if (score >= 4.0 && score <= 6.9) {
    severityLabel = 'MEDIUM';
    severityClass = 'badge-medium';
    themeColor = 'var(--status-medium)';
  } else if (score >= 7.0 && score <= 8.9) {
    severityLabel = 'HIGH';
    severityClass = 'badge-high';
    themeColor = 'var(--status-high)';
  } else if (score >= 9.0) {
    severityLabel = 'CRITICAL';
    severityClass = 'badge-high'; // Employs red badge structure
    themeColor = 'var(--status-high)';
  }

  // Update DOM classes
  calcSeverityBadge.textContent = severityLabel;
  calcSeverityBadge.className = `cvss-label ${severityClass}`;
  
  // Dynamic CSS variables animations
  gaugeFill.style.stroke = themeColor;
  gaugeFill.style.filter = 'none'; // Minimal corporate style, no shadows
  
  if (severityLabel === 'CRITICAL') {
    calcScoreText.style.color = 'var(--status-high)';
    calcScoreText.style.textShadow = 'none';
  } else {
    calcScoreText.style.color = '#fff';
    calcScoreText.style.textShadow = 'none';
  }
}


// ==========================================================================
// 4. GENERAL ASSETS UTILITIES (Downloads helper)
// ==========================================================================
function downloadFile(filePath) {
  // Construct helper dynamic elements to download files directly
  const link = document.createElement('a');
  link.href = '../' + filePath; // Traverse up one folder relative to dashboard/
  link.download = filePath.substring(filePath.lastIndexOf('/') + 1);
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
}

// Initializing loader sequences on document launch
window.addEventListener('DOMContentLoaded', () => {
  // Render default profiles
  loadVulnerabilityProfile('bola');
  
  // Calculate default CVSS 3.1 score metrics
  calculateCVSS();
});

// Bind click events on Risk Matrix cells to dynamically switch profiles
document.querySelectorAll('.matrix-cell.tooltip').forEach(cell => {
  cell.style.cursor = 'pointer';
  cell.addEventListener('click', () => {
    const threat = cell.getAttribute('data-threat');
    let targetId = 'bola';
    if (threat === 'Missing Auth') targetId = 'auth';
    else if (threat === 'BOLA & Exposure') targetId = 'bola';
    else if (threat === 'Verbose Errors') targetId = 'error';
    else if (threat === 'Rate Limit') targetId = 'rate';
    else if (threat === 'Docs') targetId = 'asset';
    
    const selectorItem = document.querySelector(`#vuln-selector .vuln-item[data-vuln="${targetId}"]`);
    if (selectorItem) {
      selectorItem.click();
      
      // Add a subtle brief border highlight on the sandbox card to draw focus!
      const sandboxCard = document.getElementById('sandbox-card');
      if (sandboxCard) {
        sandboxCard.style.borderColor = 'var(--border-focus)';
        setTimeout(() => {
          sandboxCard.style.borderColor = 'var(--border-light)';
        }, 300);
      }
    }
  });
});
