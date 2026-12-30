
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const cookieParser = require("cookie-parser");

const authRoutes = require("./routes/authRoutes");
const invitationRoutes = require("./routes/invitationRoutes");
const userRoutes = require("./routes/userRoutes");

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
  const safeOptions =
    options && typeof options === "object" ? options : {};

  const app = express();

  app.disable("x-powered-by");

  app.use(helmet());

  app.use(
    cors({
      origin: process.env.CLIENT_URL,
      credentials: true,
    })
  );

  app.use(express.json({ limit: "100kb" }));
  app.use(cookieParser());

  const apiLimiter = Object.prototype.hasOwnProperty.call(
    safeOptions,
    "apiLimiter"
  )
    ? safeOptions.apiLimiter
    : tryLoadOptionalM1Export(
      "./middleware/securityMiddleware",
      "apiLimiter"
    );

  const authLimiter = Object.prototype.hasOwnProperty.call(
    safeOptions,
    "authLimiter"
  )
    ? safeOptions.authLimiter
    : tryLoadOptionalM1Export(
      "./middleware/securityMiddleware",
      "authLimiter"
    );

  const protectOrigin = Object.prototype.hasOwnProperty.call(
    safeOptions,
    "protectOrigin"
  )
    ? safeOptions.protectOrigin
    : tryLoadOptionalM1Export(
      "./middleware/securityMiddleware",
      "protectOrigin"
    );

  if (typeof apiLimiter === "function") {
    app.use("/api", apiLimiter);
  }

  if (typeof authLimiter === "function") {
    app.use("/api/auth/login", authLimiter);
    app.use("/api/auth/register", authLimiter);
    app.use("/api/invitations/accept", authLimiter);
  }

  if (typeof protectOrigin === "function") {
    app.use("/api/auth/login", protectOrigin);
    app.use("/api/auth/refresh", protectOrigin);
    app.use("/api/auth/logout", protectOrigin);
  }

  app.get("/api/health", (req, res) => {
    res.status(200).json({
      success: true,
      message: "OmniPost CMS API is running",
    });
  });

  app.use("/api/auth", authRoutes);
  app.use("/api/invitations", invitationRoutes);
  app.use("/api/users", userRoutes);

  const socialAccountRouter =
    safeOptions.socialAccountRouter || createSocialAccountRouter();

  app.use("/api/social-accounts", socialAccountRouter);

  const m1NotFound = tryLoadOptionalM1Export(
    "./middleware/errorMiddleware",
    "notFound"
  );

  app.use(m1NotFound || defaultNotFound);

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
