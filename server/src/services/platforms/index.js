const {
  SUPPORTED_PLATFORMS,
  createAdapterRegistry,
  defaultAdapterRegistry,
} = require("./adapterRegistry");
const {
  SandboxAdapter,
  createSandboxAdapter,
} = require("./sandboxAdapter");

function registerDefaultAdapters(registry = defaultAdapterRegistry) {
  if (!registry.has("sandbox")) {
    registry.register(createSandboxAdapter());
  }

  return registry;
}

// Register built-in adapters once on module load
registerDefaultAdapters(defaultAdapterRegistry);

module.exports = {
  SUPPORTED_PLATFORMS,
  defaultAdapterRegistry,
  createAdapterRegistry,
  registerDefaultAdapters,
  SandboxAdapter,
  createSandboxAdapter,
};
