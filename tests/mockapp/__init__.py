"""Local mock web application for 0xDATE testing.

Intentionally weak behaviors (for framework validation ONLY - never expose):
  - no security headers
  - CORS origin reflection with credentials on /api/cors
  - unsafe methods allowed on /api/data
  - verbose error disclosure on /api/error
  - exposed .env and .git/HEAD
  - GraphQL introspection, Swagger docs
  - IDOR-able object references /api/users/<id>
  - NoSQL-injectable login ($ne divergence)
  - out-of-scope redirect at /redirect-out (for scope enforcement tests)
"""