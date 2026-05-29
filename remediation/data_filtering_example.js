/**
 * @file data_filtering_example.js
 * @description Data Transfer Object (DTO) serialization framework. Prevents Excessive 
 * Data Exposure (OWASP API Security Top 10 Finding #2) by explicitly filtering out
 * sensitive database attributes based on user scopes and privileges.
 * 
 * Part of Future Interns Cybersecurity Internship Task 3 (2026).
 */

/**
 * Base User Model Representation (Database Mock Row)
 */
const mockUserDbRecord = {
  id: 42,
  name: "John Doe",
  username: "johndoe",
  email: "john.doe@internal-enterprise.com",
  ssn_hash: "sha256$e10adc3949ba59abbe56e057f20f883e", // Sensitive PII
  salary_grade: "Band-E", // Administrative metadata
  roles: ["developer"],
  address: {
    street: "123 Secure Cyber Lane",
    city: "San Francisco",
    state: "CA",
    zipcode: "94107",
    geo: {
      lat: "37.774929", // High precision geolocation coordinate
      lng: "-122.419416"
    }
  },
  phone_number: "+1-555-019-2834", // PII
  company_internal_id: "CORP-98831-X" // Sensitive infrastructure marker
};

/**
 * DTO Class: Public User Details
 * Restricts exposed properties to generic non-sensitive details only.
 */
class PublicUserDTO {
  constructor(user) {
    this.id = user.id;
    this.name = user.name;
    this.username = user.username;
    // Sanitized contact fields only
    this.email = user.email; 
  }
}

/**
 * DTO Class: Authenticated Self Account Profile
 * Allows access to owned phone, and city-level locations but keeps internal codes and system markers hidden.
 */
class SelfUserDTO {
  constructor(user) {
    this.id = user.id;
    this.name = user.name;
    this.username = user.username;
    this.email = user.email;
    this.phone_number = user.phone_number;
    
    // Abstracted address metadata: strip high precision GPS coordinates
    this.address = {
      city: user.address.city,
      state: user.address.state,
      zipcode: user.address.zipcode
    };
    
    this.roles = user.roles;
  }
}

/**
 * DTO Class: Administrative Record Details
 * Permits viewing complete details for high-integrity personnel.
 */
class AdminUserDTO {
  constructor(user) {
    Object.assign(this, user); // Administrative users bypass stripping filters
  }
}

/**
 * Main Serialization Dispatcher Utility
 * Assesses client security clearances and generates the appropriate safe DTO profile.
 * 
 * @param {Object} rawUser - The unprocessed user database payload.
 * @param {Object} requestUserContext - Authenticated user request context (req.user).
 */
const serializeUserResponse = (rawUser, requestUserContext) => {
  if (!requestUserContext) {
    // Unauthenticated public request -> strictly return minimal directory fields
    return new PublicUserDTO(rawUser);
  }

  const { id: authenticatedUserId, role } = requestUserContext;

  // 1. Admin Exception Check
  if (role === 'admin') {
    return new AdminUserDTO(rawUser);
  }

  // 2. Resource Ownership Check
  if (rawUser.id === authenticatedUserId) {
    return new SelfUserDTO(rawUser);
  }

  // 3. Authenticated standard third-party viewer
  return new PublicUserDTO(rawUser);
};

// Demonstration Endpoint handler usage example
const handleGetUserById = (req, res) => {
  try {
    // Simulated database retrieval
    const dbRecord = mockUserDbRecord; 
    
    // Serialize output safely using requester security scope
    const safeOutput = serializeUserResponse(dbRecord, req.user);
    
    res.status(200).json({
      success: true,
      data: safeOutput
    });
  } catch (error) {
    // Secure error fallback preventing stack trace leaks
    res.status(500).json({
      success: false,
      error: "Internal Server Error",
      message: "An error occurred retrieving details."
    });
  }
};

module.exports = {
  PublicUserDTO,
  SelfUserDTO,
  AdminUserDTO,
  serializeUserResponse,
  handleGetUserById
};
