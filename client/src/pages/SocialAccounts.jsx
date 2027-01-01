import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import DashboardLayout from "../layouts/DashboardLayout";
import { useAuth } from "../hooks/useAuth";
import socialAccountService, {
    extractApiErrorMessage,
} from "../services/socialAccountService";
import PlatformConnectionCard from "../components/social/PlatformConnectionCard";
import ConnectedAccountCard from "../components/social/ConnectedAccountCard";
import "../components/social/SocialAccounts.css";

const ACCOUNT_STATUS_OPTIONS = Object.freeze([
    { value: "connected", label: "Connected" },
    { value: "expiring", label: "Expiring soon" },
    { value: "expired", label: "Expired" },
    { value: "revoked", label: "Revoked" },
    { value: "error", label: "Needs attention" },
    { value: "disconnected", label: "Disconnected" },
]);

const ATTENTION_STATUSES = new Set(["expiring", "expired", "revoked", "error"]);

const SAFE_OAUTH_RETURN_MESSAGES = Object.freeze({
    INVALID_GRANT:
        "The authorization session expired or was already used. Please try connecting again.",
    PROVIDER_AUTH_FAILED:
        "Authorization was declined or could not be verified by the platform.",
    INSUFFICIENT_SCOPES:
        "Required permissions were not granted by the social platform.",
    PROVIDER_NOT_CONFIGURED:
        "This social platform is not configured on the server.",
    RATE_LIMITED:
        "Too many requests to the social platform. Please try again shortly.",
    PROVIDER_UNAVAILABLE:
        "The social platform is temporarily unavailable. Please try again.",
    UNSUPPORTED_PLATFORM: "The selected social platform is not supported.",
    VALIDATION_ERROR: "Invalid OAuth callback parameters.",
    PROVIDER_ERROR: "Could not complete the social account connection.",
});

function isSafeRedirectUrl(url) {
    if (typeof url !== "string" || url.trim().length === 0) {
        return false;
    }

    try {
        const parsed = new URL(url.trim());
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
            return false;
        }
        if (parsed.username.length > 0 || parsed.password.length > 0) {
            return false;
        }
        return true;
    } catch {
        return false;
    }
}

function getAccountId(account) {
    const raw = account?._id ?? account?.id;
    return typeof raw === "string" ? raw.trim() : "";
}

function parseOAuthNotice(searchParams) {
    const oauthOutcome = searchParams.get("oauth");
    if (!oauthOutcome) {
        return null;
    }

    const normalizedOutcome = oauthOutcome.trim().toLowerCase();
    const codeParam = searchParams.get("code");

    if (normalizedOutcome === "success") {
        return {
            type: "success",
            message: "Social account connected successfully.",
        };
    }

    if (normalizedOutcome === "error") {
        const safeMessage =
            (typeof codeParam === "string" &&
                Object.prototype.hasOwnProperty.call(
                    SAFE_OAUTH_RETURN_MESSAGES,
                    codeParam
                ) &&
                SAFE_OAUTH_RETURN_MESSAGES[codeParam]) ||
            SAFE_OAUTH_RETURN_MESSAGES.PROVIDER_ERROR;
        return {
            type: "error",
            message: safeMessage,
        };
    }

    return null;
}

export default function SocialAccounts() {
    const { workspace, hasRole } = useAuth();
    const navigate = useNavigate();
    const [searchParams, setSearchParams] = useSearchParams();

    const isAdmin = hasRole("admin");

    const [oauthNotice, setOauthNotice] = useState(() =>
        parseOAuthNotice(searchParams)
    );
    const [platforms, setPlatforms] = useState([]);
    const [allAccounts, setAllAccounts] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState("");
    const [success, setSuccess] = useState("");
    const [busyAction, setBusyAction] = useState(null);
    const [platformFilter, setPlatformFilter] = useState("");
    const [statusFilter, setStatusFilter] = useState("");

    const mountedRef = useRef(true);
    const busyRef = useRef(false);
    const reloadingRef = useRef(false);
    const loadRequestIdRef = useRef(0);

    // Track component mount status safely across StrictMode double-invocations
    useEffect(() => {
        mountedRef.current = true;
        return () => {
            mountedRef.current = false;
        };
    }, []);

    // Strip only oauth and code params from the URL while preserving unrelated params
    useEffect(() => {
        if (!searchParams.has("oauth") && !searchParams.has("code")) {
            return;
        }

        const nextParams = new URLSearchParams(searchParams);
        nextParams.delete("oauth");
        nextParams.delete("code");
        setSearchParams(nextParams, { replace: true });
    }, [searchParams, setSearchParams]);

    // Reset busy lock if browser restores this page from bfcache after OAuth navigation
    useEffect(() => {
        function handlePageShow(event) {
            if (event.persisted) {
                busyRef.current = false;
                setBusyAction(null);
            }
        }

        window.addEventListener("pageshow", handlePageShow);
        return () => {
            window.removeEventListener("pageshow", handlePageShow);
        };
    }, []);

    // Initial load of workspace platforms and full account list
    useEffect(() => {
        let active = true;
        const requestId = ++loadRequestIdRef.current;
        reloadingRef.current = true;

        Promise.all([
            socialAccountService.getPlatforms(),
            socialAccountService.getAccounts(),
        ])
            .then(([platformList, accountList]) => {
                if (!active || loadRequestIdRef.current !== requestId) {
                    return;
                }
                setPlatforms(Array.isArray(platformList) ? platformList : []);
                setAllAccounts(Array.isArray(accountList) ? accountList : []);
            })
            .catch((err) => {
                if (!active || loadRequestIdRef.current !== requestId) {
                    return;
                }
                setError(
                    extractApiErrorMessage(
                        err,
                        "Unable to load social account integrations."
                    )
                );
            })
            .finally(() => {
                if (loadRequestIdRef.current === requestId) {
                    reloadingRef.current = false;
                    if (active) {
                        setLoading(false);
                    }
                }
            });

        return () => {
            active = false;
            if (loadRequestIdRef.current === requestId) {
                loadRequestIdRef.current += 1;
                reloadingRef.current = false;
            }
        };
    }, []);

    const platformMap = useMemo(() => {
        const map = new Map();
        for (const item of platforms) {
            if (item?.platform) {
                map.set(item.platform, item);
            }
        }
        return map;
    }, [platforms]);

    // Workspace-wide counts derived from allAccounts so active filters never distort them
    const connectedCountByPlatform = useMemo(() => {
        const counts = new Map();
        for (const account of allAccounts) {
            if (account.status !== "disconnected") {
                counts.set(
                    account.platform,
                    (counts.get(account.platform) || 0) + 1
                );
            }
        }
        return counts;
    }, [allAccounts]);

    const filterPlatformOptions = useMemo(() => {
        const seen = new Map();
        for (const item of platforms) {
            if (item?.platform) {
                seen.set(item.platform, item.displayName || item.platform);
            }
        }
        for (const account of allAccounts) {
            if (account?.platform && !seen.has(account.platform)) {
                seen.set(account.platform, account.platform);
            }
        }
        return Array.from(seen.entries()).map(([value, label]) => ({
            value,
            label,
        }));
    }, [platforms, allAccounts]);

    const summaryStats = useMemo(() => {
        const activeConnected = allAccounts.filter(
            (account) => account.status === "connected"
        ).length;
        const needsAttention = allAccounts.filter((account) =>
            ATTENTION_STATUSES.has(account.status)
        ).length;
        const configuredPlatforms = platforms.filter(
            (platform) => platform.configured
        ).length;

        return {
            activeConnected,
            needsAttention,
            configuredPlatforms,
            totalPlatforms: platforms.length,
        };
    }, [allAccounts, platforms]);

    // Filtered display list derived from allAccounts; updates automatically after mutations
    const filteredAccounts = useMemo(() => {
        return allAccounts.filter((account) => {
            if (platformFilter && account.platform !== platformFilter) {
                return false;
            }
            if (statusFilter && account.status !== statusFilter) {
                return false;
            }
            return true;
        });
    }, [allAccounts, platformFilter, statusFilter]);

    async function handleReload() {
        if (busyRef.current || reloadingRef.current) {
            return;
        }

        const requestId = ++loadRequestIdRef.current;
        reloadingRef.current = true;
        setLoading(true);
        setError("");
        setSuccess("");
        setOauthNotice(null);

        try {
            const [platformList, accountList] = await Promise.all([
                socialAccountService.getPlatforms(),
                socialAccountService.getAccounts(),
            ]);

            if (
                !mountedRef.current ||
                loadRequestIdRef.current !== requestId
            ) {
                return;
            }

            setPlatforms(Array.isArray(platformList) ? platformList : []);
            setAllAccounts(Array.isArray(accountList) ? accountList : []);
        } catch (err) {
            if (
                !mountedRef.current ||
                loadRequestIdRef.current !== requestId
            ) {
                return;
            }
            setError(
                extractApiErrorMessage(
                    err,
                    "Unable to refresh social accounts."
                )
            );
        } finally {
            if (loadRequestIdRef.current === requestId) {
                reloadingRef.current = false;
                if (mountedRef.current) {
                    setLoading(false);
                }
            }
        }
    }

    async function handleConnect(platformId) {
        if (!isAdmin || busyRef.current) {
            return;
        }

        busyRef.current = true;
        setBusyAction(`connect:${platformId}`);
        setError("");
        setSuccess("");
        setOauthNotice(null);

        try {
            const connectOptions =
                platformId === "sandbox" ? { usePkce: true } : {};
            const result = await socialAccountService.initiateConnection(
                platformId,
                connectOptions
            );

            if (!isSafeRedirectUrl(result?.authorizationUrl)) {
                throw new Error("Invalid authorization URL received");
            }

            const parsedTarget = new URL(result.authorizationUrl.trim());

            if (
                parsedTarget.origin === window.location.origin &&
                parsedTarget.pathname === "/sandbox/authorize"
            ) {
                busyRef.current = false;
                if (mountedRef.current) {
                    setBusyAction(null);
                }
                navigate(`${parsedTarget.pathname}${parsedTarget.search}`);
                return;
            }

            window.location.assign(parsedTarget.toString());
        } catch (err) {
            if (mountedRef.current) {
                setError(
                    extractApiErrorMessage(
                        err,
                        "Unable to initiate social account connection."
                    )
                );
                setBusyAction(null);
            }
            busyRef.current = false;
        }
    }

    async function handleCheckHealth(account) {
        const accountId = getAccountId(account);
        if (!isAdmin || !accountId || busyRef.current) {
            return;
        }

        busyRef.current = true;
        setBusyAction(`health:${accountId}`);
        setError("");
        setSuccess("");
        setOauthNotice(null);

        try {
            const result = await socialAccountService.checkAccountHealth(
                accountId
            );

            if (!mountedRef.current) {
                return;
            }

            if (result?.account) {
                setAllAccounts((previous) =>
                    previous.map((item) =>
                        getAccountId(item) === accountId
                            ? result.account
                            : item
                    )
                );
            }

            const statusLabel = result?.health?.status || "checked";
            const isHealthy = result?.health?.healthy !== false;

            if (isHealthy) {
                setSuccess(
                    `Health check passed for ${account.accountName} (${statusLabel}).`
                );
            } else {
                const detail =
                    typeof result?.health?.message === "string" &&
                    result.health.message.trim().length > 0
                        ? ` ${result.health.message.trim()}`
                        : "";
                setError(
                    `Health check flagged ${account.accountName} (${statusLabel}).${detail}`
                );
            }
        } catch (err) {
            if (mountedRef.current) {
                setError(
                    extractApiErrorMessage(
                        err,
                        `Unable to check health for ${account.accountName}.`
                    )
                );
            }
        } finally {
            busyRef.current = false;
            if (mountedRef.current) {
                setBusyAction(null);
            }
        }
    }

    async function handleRefreshToken(account) {
        const accountId = getAccountId(account);
        if (!isAdmin || !accountId || busyRef.current) {
            return;
        }

        busyRef.current = true;
        setBusyAction(`refresh:${accountId}`);
        setError("");
        setSuccess("");
        setOauthNotice(null);

        try {
            const updatedAccount =
                await socialAccountService.refreshAccountToken(accountId);

            if (!mountedRef.current) {
                return;
            }

            if (updatedAccount) {
                setAllAccounts((previous) =>
                    previous.map((item) =>
                        getAccountId(item) === accountId
                            ? updatedAccount
                            : item
                    )
                );
            }

            setSuccess(
                `Access token refreshed for ${account.accountName}.`
            );
        } catch (err) {
            if (mountedRef.current) {
                setError(
                    extractApiErrorMessage(
                        err,
                        `Unable to refresh token for ${account.accountName}.`
                    )
                );
            }
        } finally {
            busyRef.current = false;
            if (mountedRef.current) {
                setBusyAction(null);
            }
        }
    }

    async function handleDisconnect(account) {
        const accountId = getAccountId(account);
        if (!isAdmin || !accountId || busyRef.current) {
            return;
        }

        const confirmed = window.confirm(
            `Disconnect ${account.accountName} (${account.platform}) from ${
                workspace?.name || "this workspace"
            }? Stored credentials will be cleared.`
        );

        if (!confirmed) {
            return;
        }

        busyRef.current = true;
        setBusyAction(`disconnect:${accountId}`);
        setError("");
        setSuccess("");
        setOauthNotice(null);

        try {
            const result = await socialAccountService.disconnectAccount(
                accountId
            );

            if (!mountedRef.current) {
                return;
            }

            if (result?.account) {
                setAllAccounts((previous) =>
                    previous.map((item) =>
                        getAccountId(item) === accountId
                            ? result.account
                            : item
                    )
                );
            }

            setSuccess(
                result?.remoteRevoked
                    ? `${account.accountName} was disconnected and provider tokens were revoked.`
                    : `${account.accountName} was disconnected and local credentials were cleared.`
            );
        } catch (err) {
            if (mountedRef.current) {
                setError(
                    extractApiErrorMessage(
                        err,
                        `Unable to disconnect ${account.accountName}.`
                    )
                );
            }
        } finally {
            busyRef.current = false;
            if (mountedRef.current) {
                setBusyAction(null);
            }
        }
    }

    const isAnyBusy = busyAction !== null;

    return (
        <DashboardLayout title="Social Connections">
            <section className="dashboard-content m2-page">
                <div className="m1-page-heading">
                    <div className="m1-eyebrow">SOCIAL INTEGRATIONS</div>
                    <h1>Social Connections</h1>
                    <p className="muted">
                        Connect, monitor, and manage social media accounts for{" "}
                        {workspace?.name || "your workspace"}.
                    </p>
                </div>

                {!isAdmin && (
                    <div className="m2-readonly-notice" role="note">
                        You have read-only access to workspace social accounts.
                        Contact a workspace administrator to connect, refresh,
                        check health, or disconnect accounts.
                    </div>
                )}

                <div className="dashboard-grid">
                    <article className="info-card">
                        <h2>Connected accounts</h2>
                        <div className="stat-value">
                            {summaryStats.activeConnected}
                        </div>
                        <p className="muted">Active connections in workspace</p>
                    </article>

                    <article className="info-card">
                        <h2>Needs attention</h2>
                        <div className="stat-value">
                            {summaryStats.needsAttention}
                        </div>
                        <p className="muted">
                            Expiring, expired, revoked, or errored
                        </p>
                    </article>

                    <article className="info-card">
                        <h2>Available platforms</h2>
                        <div className="stat-value">
                            {summaryStats.configuredPlatforms} /{" "}
                            {summaryStats.totalPlatforms}
                        </div>
                        <p className="muted">Ready to connect on server</p>
                    </article>
                </div>

                {oauthNotice && (
                    <div
                        className={`${
                            oauthNotice.type === "error"
                                ? "error-message"
                                : "success-message"
                        } m2-notice-row`}
                        role={oauthNotice.type === "error" ? "alert" : "status"}
                    >
                        <span>{oauthNotice.message}</span>
                        <button
                            type="button"
                            className="m2-notice-dismiss"
                            aria-label="Dismiss notification"
                            onClick={() => setOauthNotice(null)}
                        >
                            Dismiss
                        </button>
                    </div>
                )}

                {error && (
                    <div className="error-message" role="alert">
                        {error}
                    </div>
                )}

                {success && (
                    <div className="success-message" role="status">
                        {success}
                    </div>
                )}

                <section
                    className="management-panel"
                    aria-labelledby="m2-platforms-heading"
                >
                    <div className="management-toolbar">
                        <div>
                            <h2 id="m2-platforms-heading">
                                Available Platforms
                            </h2>
                            <p className="muted m2-section-subtitle">
                                Platforms registered on the backend integration
                                service.
                            </p>
                        </div>
                    </div>

                    {loading ? (
                        <p className="muted" role="status">
                            Loading available platforms...
                        </p>
                    ) : platforms.length === 0 ? (
                        <p className="muted">
                            No social platforms are currently registered on the
                            server.
                        </p>
                    ) : (
                        <div className="m2-platform-grid">
                            {platforms.map((platformInfo) => (
                                <PlatformConnectionCard
                                    key={platformInfo.platform}
                                    platformInfo={platformInfo}
                                    connectedCount={
                                        connectedCountByPlatform.get(
                                            platformInfo.platform
                                        ) || 0
                                    }
                                    canManage={isAdmin}
                                    isConnecting={
                                        busyAction ===
                                        `connect:${platformInfo.platform}`
                                    }
                                    isAnyBusy={isAnyBusy}
                                    onConnect={handleConnect}
                                />
                            ))}
                        </div>
                    )}
                </section>

                <section
                    className="management-panel"
                    aria-labelledby="m2-accounts-heading"
                >
                    <div className="management-toolbar">
                        <div>
                            <h2 id="m2-accounts-heading">Connected Accounts</h2>
                            <p className="muted m2-section-subtitle">
                                Workspace-scoped social accounts and connection
                                health.
                            </p>
                        </div>

                        <div className="m2-filter-controls">
                            <select
                                aria-label="Filter accounts by platform"
                                value={platformFilter}
                                disabled={loading || isAnyBusy}
                                onChange={(event) =>
                                    setPlatformFilter(event.target.value)
                                }
                            >
                                <option value="">All platforms</option>
                                {filterPlatformOptions.map((option) => (
                                    <option
                                        key={option.value}
                                        value={option.value}
                                    >
                                        {option.label}
                                    </option>
                                ))}
                            </select>

                            <select
                                aria-label="Filter accounts by status"
                                value={statusFilter}
                                disabled={loading || isAnyBusy}
                                onChange={(event) =>
                                    setStatusFilter(event.target.value)
                                }
                            >
                                <option value="">All statuses</option>
                                {ACCOUNT_STATUS_OPTIONS.map((option) => (
                                    <option
                                        key={option.value}
                                        value={option.value}
                                    >
                                        {option.label}
                                    </option>
                                ))}
                            </select>

                            <button
                                type="button"
                                className="m2-secondary-button"
                                disabled={loading || isAnyBusy}
                                onClick={handleReload}
                            >
                                {loading ? "Loading..." : "Reload"}
                            </button>
                        </div>
                    </div>

                    {loading ? (
                        <p className="muted" role="status">
                            Loading connected accounts...
                        </p>
                    ) : filteredAccounts.length === 0 ? (
                        <div className="m2-empty-state">
                            <p>
                                {platformFilter || statusFilter
                                    ? "No social accounts match the selected filters."
                                    : "No social accounts are connected to this workspace yet."}
                            </p>
                            {(platformFilter || statusFilter) && (
                                <button
                                    type="button"
                                    className="m2-secondary-button"
                                    onClick={() => {
                                        setPlatformFilter("");
                                        setStatusFilter("");
                                    }}
                                >
                                    Clear filters
                                </button>
                            )}
                        </div>
                    ) : (
                        <div className="m2-account-list">
                            {filteredAccounts.map((account) => {
                                const accountId = getAccountId(account);
                                return (
                                    <ConnectedAccountCard
                                        key={accountId}
                                        account={account}
                                        platformCapabilities={platformMap.get(
                                            account.platform
                                        )}
                                        canManage={isAdmin}
                                        busyAction={busyAction}
                                        isAnyBusy={isAnyBusy}
                                        onCheckHealth={handleCheckHealth}
                                        onRefreshToken={handleRefreshToken}
                                        onDisconnect={handleDisconnect}
                                    />
                                );
                            })}
                        </div>
                    )}
                </section>
            </section>
        </DashboardLayout>
    );
}
