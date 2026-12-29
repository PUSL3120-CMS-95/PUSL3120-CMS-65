const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const cookieParser = require("cookie-parser");

const {
  createSocialAccountRouter,
} = require("./routes/socialAccountRoutes");
const {
  IntegrationError,
} = require("./services/platforms/integrationError");

function tryLoadOptionalM1Export(modulePath, exportName) {
  let resolvedPath;
  try {
    resolvedPath = require.resolve(modulePath);
  } catch (error) {
    if (error && error.code === "MODULE_NOT_FOUND") {
      return null;
    }
    throw error;
  }

  const loaded = require(resolvedPath);
  return typeof loaded?.[exportName] === "function"
    ? loaded[exportName]
    : null;
}

function defaultNotFound(req, res) {
  return res.status(404).json({
    success: false,
    message: "API endpoint not found",
  });
}

function createGlobalErrorHandler(fallbackErrorHandler) {
  return function globalErrorHandler(error, req, res, next) {
    if (res.headersSent) {
      return next(error);
    }

    if (error instanceof IntegrationError) {
      return res.status(error.statusCode).json(error.toSafeJSON());
    }

    if (typeof fallbackErrorHandler === "function") {
      return fallbackErrorHandler(error, req, res, next);
    }

    if (error?.type === "entity.parse.failed") {
      return res.status(400).json({
        success: false,
        message: "Invalid JSON request",
      });
    }

    if (error?.type === "entity.too.large") {
      return res.status(413).json({
        success: false,
        message: "Request body is too large",
      });
    }

    return res.status(500).json({
      success: false,
      message: "Internal server error",
    });
  };
}

function createApp(options = {}) {
  const safeOptions = options && typeof options === "object" ? options : {};
  const app = express();

  app.disable("x-powered-by");

  // 1. Security headers
  app.use(helmet());

  // 2. CORS
  app.use(
    cors({
      origin: process.env.CLIENT_URL,
      credentials: true,
    })
  );

  // 3. Body & cookie parsing
  app.use(express.json({ limit: "100kb" }));
  app.use(cookieParser());

  // 4. Optional M1 general API rate limiter (never applies protectOrigin to OAuth callbacks)
  const apiLimiter = Object.prototype.hasOwnProperty.call(
    safeOptions,
    "apiLimiter"
  )
    ? safeOptions.apiLimiter
    : tryLoadOptionalM1Export("./middleware/securityMiddleware", "apiLimiter");

  if (typeof apiLimiter === "function") {
    app.use("/api", apiLimiter);
  }

  // 5. Health check endpoint
  app.get("/api/health", (req, res) => {
    res.status(200).json({
      success: true,
      message: "OmniPost CMS API is running",
    });
  });

  // 6. M2 Social Account Integrations router
  // Uses real M1 authenticate/authorizeRoles automatically once merged;
  // fails closed with HTTP 503 on protected routes when M1 middleware is absent.
  const socialAccountRouter =
    safeOptions.socialAccountRouter || createSocialAccountRouter();

  app.use("/api/social-accounts", socialAccountRouter);

  // 7. 404 handler
  const m1NotFound = tryLoadOptionalM1Export(
    "./middleware/errorMiddleware",
    "notFound"
  );
  app.use(m1NotFound || defaultNotFound);

  // 8. Global error handler (IntegrationError-aware, safe fallback)
  const m1ErrorHandler = tryLoadOptionalM1Export(
    "./middleware/errorMiddleware",
    "errorHandler"
  );
  app.use(createGlobalErrorHandler(m1ErrorHandler));

  return app;
}

const app = createApp();
app.createApp = createApp;

module.exports = app;
