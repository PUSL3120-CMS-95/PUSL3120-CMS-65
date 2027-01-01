import api from "./api";

function extractApiErrorMessage(error, fallbackMessage) {
    const serverMessage = error?.response?.data?.message;
    if (typeof serverMessage === "string" && serverMessage.trim().length > 0) {
        return serverMessage.trim();
    }

    return fallbackMessage;
}

async function getPlatforms() {
    const response = await api.get("/social-accounts/platforms");
    return response.data.data;
}

async function getAccounts({ platform, status } = {}) {
    const params = {};

    if (typeof platform === "string" && platform.trim().length > 0) {
        params.platform = platform.trim().toLowerCase();
    }

    if (typeof status === "string" && status.trim().length > 0) {
        params.status = status.trim().toLowerCase();
    }

    const response = await api.get("/social-accounts", { params });
    return response.data.data;
}

async function getAccount(accountId) {
    const response = await api.get(
        `/social-accounts/${encodeURIComponent(accountId)}`
    );
    return response.data.data;
}

async function initiateConnection(platform, { scopes, usePkce } = {}) {
    const body = {};

    if (Array.isArray(scopes) && scopes.length > 0) {
        body.scopes = scopes;
    }

    if (typeof usePkce === "boolean") {
        body.usePkce = usePkce;
    }

    const response = await api.post(
        `/social-accounts/${encodeURIComponent(platform)}/connect`,
        body
    );

    return response.data.data;
}

async function getSandboxAuthorizeContext({ state, redirectUri } = {}) {
    const response = await api.get("/social-accounts/sandbox/authorize", {
        params: {
            state,
            redirectUri,
        },
    });
    return response.data.data;
}

async function authorizeSandboxConnection({
    state,
    redirectUri,
    decision,
    accountId,
    scopes,
    codeChallenge,
    codeChallengeMethod,
} = {}) {
    const body = {
        state,
        redirectUri,
        decision,
    };

    if (typeof accountId === "string" && accountId.trim().length > 0) {
        body.accountId = accountId.trim();
    }

    if (Array.isArray(scopes) && scopes.length > 0) {
        body.scopes = scopes;
    }

    if (typeof codeChallenge === "string" && codeChallenge.length > 0) {
        body.codeChallenge = codeChallenge;

        if (
            typeof codeChallengeMethod === "string" &&
            codeChallengeMethod.length > 0
        ) {
            body.codeChallengeMethod = codeChallengeMethod;
        }
    }

    const response = await api.post(
        "/social-accounts/sandbox/authorize",
        body
    );
    return response.data.data;
}

async function refreshAccountToken(accountId) {
    const response = await api.post(
        `/social-accounts/${encodeURIComponent(accountId)}/refresh`
    );
    return response.data.data;
}

async function checkAccountHealth(accountId) {
    const response = await api.get(
        `/social-accounts/${encodeURIComponent(accountId)}/health`
    );
    return response.data.data;
}

async function disconnectAccount(accountId) {
    const response = await api.delete(
        `/social-accounts/${encodeURIComponent(accountId)}`
    );
    return response.data.data;
}

const socialAccountService = {
    getPlatforms,
    getAccounts,
    getAccount,
    initiateConnection,
    getSandboxAuthorizeContext,
    authorizeSandboxConnection,
    refreshAccountToken,
    checkAccountHealth,
    disconnectAccount,
    extractApiErrorMessage,
};

export { extractApiErrorMessage };
export default socialAccountService;
