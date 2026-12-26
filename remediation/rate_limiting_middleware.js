/**
 * @file rate_limiting_middleware.js
 * @description In-memory rolling-window Rate Limiting middleware for Node.js/Express.
 * Effectively prevents Denial of Service (DoS), brute force credential spraying,
 * and excessive resource consumption without external database dependencies.
 * 
 * Part of Future Interns Cybersecurity Internship Task 3 (2026).
 */

/**
 * Express Middleware factory: Custom Rate Limiter
 * Configures rate constraints per IP.
 * 
 * @param {Object} options - Config details
 * @param {number} options.windowMs - Time duration frame in milliseconds (default: 15 minutes)
 * @param {number} options.max - Permissible request threshold inside windowMs (default: 100)
 */
const createRateLimiter = (options = {}) => {
  const windowMs = options.windowMs || 15 * 60 * 1000; // 15 mins default
  const max = options.max || 100; // 100 requests default

  // Request history per client IP. Each limiter has its own, so their windows cannot mix
  const requestCache = new Map();

  // Automatic garbage collector to prevent memory leaks (runs every 5 minutes)
  setInterval(() => {
    const now = Date.now();
    for (const [ip, history] of requestCache.entries()) {
      // Filter out expired timestamps
      const activeRequests = history.timestamps.filter(time => now - time < history.windowMs);
      if (activeRequests.length === 0) {
        requestCache.delete(ip);
      } else {
        requestCache.set(ip, { ...history, timestamps: activeRequests });
      }
    }
  }, 5 * 60 * 1000).unref(); // Do not keep the process alive for cleanup

  return (req, res, next) => {
    // Resolve client IP (handle proxy layers correctly if applicable)
    const clientIp = req.ip || req.headers['x-forwarded-for'] || req.socket.remoteAddress;
    const now = Date.now();

    // Retrieve or initialize client record
    if (!requestCache.has(clientIp)) {
      requestCache.set(clientIp, {
        timestamps: [now],
        windowMs
      });

      res.setHeader('X-RateLimit-Limit', max);
      res.setHeader('X-RateLimit-Remaining', max - 1);
      res.setHeader('X-RateLimit-Reset', Math.ceil((now + windowMs) / 1000));
      return next();
    }

    const clientRecord = requestCache.get(clientIp);
    
    // Purge expired historical timestamps out of the current sliding window boundary
    clientRecord.timestamps = clientRecord.timestamps.filter(time => now - time < windowMs);
    
    const requestCount = clientRecord.timestamps.length;

    // Set Rate Limit Response Headers (Standard RFC)
    res.setHeader('X-RateLimit-Limit', max);
    res.setHeader('X-RateLimit-Remaining', Math.max(0, max - requestCount - 1));
    
    const resetTime = clientRecord.timestamps.length > 0 
      ? clientRecord.timestamps[0] + windowMs 
      : now + windowMs;
    res.setHeader('X-RateLimit-Reset', Math.ceil(resetTime / 1000));

    // Handle Limit Violations
    if (requestCount >= max) {
      const retryAfterSeconds = Math.ceil((resetTime - now) / 1000);
      res.setHeader('Retry-After', retryAfterSeconds);
      
      return res.status(429).json({
        success: false,
        error: 'Too Many Requests',
        message: 'API Request limit exceeded.',
        retryAfter: `${retryAfterSeconds}s`
      });
    }

    // Record verified transaction timestamp and proceed
    clientRecord.timestamps.push(now);
    requestCache.set(clientIp, clientRecord);
    next();
  };
};

// Ready-to-use middleware exports
module.exports = {
  createRateLimiter,
  // Standard preset: 100 requests max per 15 minutes window
  globalRateLimiter: createRateLimiter({
    windowMs: 15 * 60 * 1000,
    max: 100
  }),
  // Tight security preset for login / authentication pathways: 5 attempts per 1 minute window
  authRateLimiter: createRateLimiter({
    windowMs: 1 * 60 * 1000,
    max: 5
  })
};
