/**
 * @file authentication_implementation.js
 * @description Production-ready Node.js/Express middleware implementing robust JWT-based
 * authentication and Role-Based Access Control (RBAC). Secures sensitive API routes and
 * mitigates unauthorized entry risks.
 * 
 * Part of Future Interns Cybersecurity Internship Task 3 (2026).
 */

const jwt = require('jsonwebtoken');

// No fallback: a secret in source code would let anyone who reads it forge tokens
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  throw new Error('JWT_SECRET environment variable is required.');
}

/**
 * Express Middleware: JWT Authentication Verifier
 * Extracts and validates Bearer token from authorization header.
 */
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  
  // Enforce Header Existence
  if (!authHeader) {
    return res.status(401).json({
      success: false,
      error: 'Unauthorized',
      message: 'Access Denied. Authorization Header is missing.'
    });
  }

  // Expecting format: Bearer <JWT_Token>
  const parts = authHeader.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer') {
    return res.status(401).json({
      success: false,
      error: 'Unauthorized',
      message: 'Access Denied. Malformed Authorization Header. Format must be Bearer <token>'
    });
  }

  const token = parts[1];

  // Verify signature and expiration
  jwt.verify(token, JWT_SECRET, (err, decodedUser) => {
    if (err) {
      const errorMessage = err.name === 'TokenExpiredError' 
        ? 'Access Denied. The provided token has expired.' 
        : 'Access Denied. The provided token is invalid.';

      return res.status(403).json({
        success: false,
        error: 'Forbidden',
        message: errorMessage
      });
    }

    // Bind authenticated user data to request context
    req.user = {
      id: decodedUser.id,
      username: decodedUser.username,
      email: decodedUser.email,
      role: decodedUser.role || 'user' // Default role mapping
    };

    next();
  });
};

/**
 * Express Middleware factory: Role-Based Authorization
 * Secures administrative resources by checking active roles.
 * @param {string[]} allowedRoles - Array of roles permitted to access this resource.
 */
const authorizeRoles = (...allowedRoles) => {
  return (req, res, next) => {
    // Prevent bypass if authenticating middleware was not run
    if (!req.user) {
      return res.status(500).json({
        success: false,
        error: 'Internal Server Error',
        message: 'Security context is missing. Check middleware routing sequence.'
      });
    }

    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        success: false,
        error: 'Forbidden',
        message: `Access Denied. Role '${req.user.role}' does not have sufficient privileges.`
      });
    }

    next();
  };
};

module.exports = {
  authenticateToken,
  authorizeRoles
};
