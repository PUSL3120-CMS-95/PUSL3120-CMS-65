const { ERROR_CODES, IntegrationError } = require("./integrationError");
const {
  SUPPORTED_PLATFORMS,
  normalizePlatformIdentifier,
  validatePlatformCapabilities,
  createPlatformCapabilities,
} = require("./platformCapabilities");
const { validateAdapterContract } = require("./baseAdapter");

function createAdapterRegistry() {
  const adapters = new Map();

  function register(adapter, { replace = false } = {}) {
    const { platform } = validateAdapterContract(adapter);

    if (adapters.has(platform) && replace !== true) {
      throw new IntegrationError({
        code: ERROR_CODES.DUPLICATE_ADAPTER_REGISTRATION,
        message: `Adapter for platform "${platform}" is already registered`,
        platform,
      });
    }

    adapters.set(platform, adapter);
    return adapter;
  }

  function get(platform) {
    const normalizedPlatform = normalizePlatformIdentifier(platform);

    if (!adapters.has(normalizedPlatform)) {
      throw new IntegrationError({
        code: ERROR_CODES.ADAPTER_NOT_REGISTERED,
        message: `No adapter registered for platform "${normalizedPlatform}"`,
        platform: normalizedPlatform,
      });
    }

    return adapters.get(normalizedPlatform);
  }

  function has(platform) {
    if (typeof platform !== "string" || platform.trim().length === 0) {
      return false;
    }

    const normalized = platform.trim().toLowerCase();
    return SUPPORTED_PLATFORMS.includes(normalized) && adapters.has(normalized);
  }

  function unregister(platform) {
    const normalizedPlatform = normalizePlatformIdentifier(platform);
    return adapters.delete(normalizedPlatform);
  }

  function clear() {
    adapters.clear();
  }

  function listRegisteredPlatforms() {
    return Array.from(adapters.keys());
  }

  function listCapabilities() {
    return Array.from(adapters.entries()).map(([platform, adapter]) => {
      const capabilities = adapter.getCapabilities();
      validatePlatformCapabilities(capabilities, platform);
      return createPlatformCapabilities(capabilities);
    });
  }

  return Object.freeze({
    SUPPORTED_PLATFORMS,
    register,
    get,
    has,
    unregister,
    clear,
    listRegisteredPlatforms,
    listCapabilities,
  });
}

const defaultAdapterRegistry = createAdapterRegistry();

module.exports = {
  SUPPORTED_PLATFORMS,
  createAdapterRegistry,
  defaultAdapterRegistry,
};
