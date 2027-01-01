import { useEffect, useId, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import DashboardLayout from "../layouts/DashboardLayout";
import { useAuth } from "../hooks/useAuth";
import socialAccountService, {
    extractApiErrorMessage,
} from "../services/socialAccountService";
import "../components/social/SocialAccounts.css";

const OAUTH_STATE_REGEX = /^[0-9a-f]{64}$/;
const PKCE_CHALLENGE_REGEX = /^[A-Za-z0-9_-]{43,128}$/;
const RFC6749_SCOPE_TOKEN_REGEX = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const MAX_SCOPES_COUNT = 25;
const MAX_SCOPE_LENGTH = 100;

function hasControlChar(value) {
    for (let i = 0; i < value.length; i += 1) {
        const code = value.charCodeAt(i);
        if (code <= 0x1f || code === 0x7f) {
            return true;
        }
    }
    return false;
}

function isValidStrictRedirectUri(rawUrl) {
    if (typeof rawUrl !== "string" || hasControlChar(rawUrl)) {
        return false;
    }

    const trimmed = rawUrl.trim();
    if (
        trimmed.length === 0 ||
        /\s/.test(trimmed) ||
        trimmed.includes("\\") ||
        trimmed.includes("?") ||
        trimmed.includes("#")
    ) {
        return false;
    }

    try {
        const parsed = new URL(trimmed);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
            return false;
        }
        if (parsed.username.length > 0 || parsed.password.length > 0) {
            return false;
        }
        if (parsed.search.length > 0 || parsed.hash.length > 0) {
            return false;
        }
        return true;
    } catch {
        return false;
    }
}

function parseScopeParam(rawScope) {
    if (rawScope === null || rawScope === undefined) {
        return { scopes: [], valid: true };
    }

    if (
        typeof rawScope !== "string" ||
        rawScope.length === 0 ||
        hasControlChar(rawScope) ||
        rawScope.startsWith(" ") ||
        rawScope.endsWith(" ") ||
        rawScope.includes("  ")
    ) {
        return { scopes: [], valid: false };
    }

    const parts = rawScope.split(" ");
    if (parts.length > MAX_SCOPES_COUNT) {
        return { scopes: [], valid: false };
    }

    const scopes = [];
    const seen = new Set();

    for (const part of parts) {
        if (
            part.length === 0 ||
            part.length > MAX_SCOPE_LENGTH ||
            !RFC6749_SCOPE_TOKEN_REGEX.test(part)
        ) {
            return { scopes: [], valid: false };
        }
        if (seen.has(part)) {
            return { scopes: [], valid: false };
        }
        seen.add(part);
        scopes.push(part);
    }

    return { scopes, valid: true };
}

function resolveSafeReturnPath(candidate, decision) {
    if (
        typeof candidate === "string" &&
        candidate.startsWith("/social-accounts") &&
        !candidate.startsWith("//") &&
        !candidate.includes("\\")
    ) {
        try {
            const parsed = new URL(candidate, window.location.origin);
            if (
                parsed.origin === window.location.origin &&
                parsed.pathname === "/social-accounts"
            ) {
                return `${parsed.pathname}${parsed.search}`;
            }
        } catch {
            // Fall through to safe default
        }
    }

    return decision === "approve"
        ? "/social-accounts?oauth=success"
        : "/social-accounts?oauth=error&code=PROVIDER_AUTH_FAILED";
}

function formatExpiration(value) {
    if (!value) {
        return "Shortly";
    }

    const parsed = new Date(value);
    if (Number.isNaN(parsed.getTime())) {
        return "Shortly";
    }

    return parsed.toLocaleString();
}

export default function SandboxAuthorize() {
    const { workspace, hasRole } = useAuth();
    const navigate = useNavigate();
    const [searchParams] = useSearchParams();
    const radioGroupName = useId();

    const isAdmin = hasRole("admin");

    const parsedParams = useMemo(() => {
        const stateValues = searchParams.getAll("state");
        const redirectUriValues = searchParams.getAll("redirect_uri");
        const scopeValues = searchParams.getAll("scope");
        const codeChallengeValues = searchParams.getAll("code_challenge");
        const codeChallengeMethodValues = searchParams.getAll(
            "code_challenge_method"
        );

        if (
            stateValues.length > 1 ||
            redirectUriValues.length > 1 ||
            scopeValues.length > 1 ||
            codeChallengeValues.length > 1 ||
            codeChallengeMethodValues.length > 1
        ) {
            return {
                valid: false,
                error: "Duplicate OAuth authorization parameters were detected. Please restart the connection from Social Connections.",
            };
        }

        if (stateValues.length !== 1 || !OAUTH_STATE_REGEX.test(stateValues[0])) {
            return {
                valid: false,
                error: "The Sandbox authorization session parameter is missing or invalid. Please restart the connection from Social Connections.",
            };
        }

        if (
            redirectUriValues.length !== 1 ||
            !isValidStrictRedirectUri(redirectUriValues[0])
        ) {
            return {
                valid: false,
                error: "The Sandbox callback destination is missing or invalid. Please restart the connection from Social Connections.",
            };
        }

        const rawScope = scopeValues.length === 1 ? scopeValues[0] : null;
        const parsedScope = parseScopeParam(rawScope);
        if (!parsedScope.valid) {
            return {
                valid: false,
                error: "The requested Sandbox permission scopes are invalid or duplicated. Please restart the connection from Social Connections.",
            };
        }

        const hasChallenge = codeChallengeValues.length === 1;
        const hasMethod = codeChallengeMethodValues.length === 1;

        if (hasChallenge !== hasMethod) {
            return {
                valid: false,
                error: "Inconsistent PKCE authorization parameters. Both code_challenge and code_challenge_method must be provided together.",
            };
        }

        if (hasChallenge) {
            const rawCodeChallenge = codeChallengeValues[0];
            const rawCodeChallengeMethod = codeChallengeMethodValues[0];

            if (!PKCE_CHALLENGE_REGEX.test(rawCodeChallenge)) {
                return {
                    valid: false,
                    error: "Invalid PKCE challenge parameter. Please restart the connection from Social Connections.",
                };
            }

            if (rawCodeChallengeMethod !== "S256") {
                return {
                    valid: false,
                    error: "Unsupported PKCE challenge method. Please restart the connection from Social Connections.",
                };
            }
        }

        return {
            valid: true,
            error: "",
            state: stateValues[0],
            redirectUri: new URL(redirectUriValues[0].trim()).toString(),
            scopes: parsedScope.scopes,
            codeChallenge: hasChallenge ? codeChallengeValues[0] : undefined,
            codeChallengeMethod: hasMethod
                ? codeChallengeMethodValues[0]
                : undefined,
        };
    }, [searchParams]);

    const [contextState, setContextState] = useState({
        key: null,
        data: null,
        error: "",
    });
    const [chosenAccountId, setChosenAccountId] = useState("");
    const [submittingDecision, setSubmittingDecision] = useState(null);
    const [submitError, setSubmitError] = useState("");

    const mountedRef = useRef(true);
    const requestIdRef = useRef(0);
    const submittingRef = useRef(false);

    useEffect(() => {
        mountedRef.current = true;
        return () => {
            mountedRef.current = false;
        };
    }, []);

    const fetchKey =
        isAdmin && parsedParams.valid
            ? `${parsedParams.state}|${parsedParams.redirectUri}`
            : null;

    useEffect(() => {
        if (fetchKey === null) {
            requestIdRef.current += 1;
            return undefined;
        }

        const currentRequestId = ++requestIdRef.current;

        socialAccountService
            .getSandboxAuthorizeContext({
                state: parsedParams.state,
                redirectUri: parsedParams.redirectUri,
            })
            .then((data) => {
                if (requestIdRef.current !== currentRequestId) {
                    return;
                }
                setContextState({
                    key: fetchKey,
                    data,
                    error: "",
                });
            })
            .catch((err) => {
                if (requestIdRef.current !== currentRequestId) {
                    return;
                }
                setContextState({
                    key: fetchKey,
                    data: null,
                    error: extractApiErrorMessage(
                        err,
                        "This Sandbox authorization session is invalid or has expired. Please start a new connection."
                    ),
                });
            });

        return () => {
            if (requestIdRef.current === currentRequestId) {
                requestIdRef.current += 1;
            }
        };
    }, [fetchKey, parsedParams.state, parsedParams.redirectUri]);

    const loading = fetchKey !== null && contextState.key !== fetchKey;
    const context =
        fetchKey !== null && contextState.key === fetchKey
            ? contextState.data
            : null;
    const loadError =
        fetchKey !== null && contextState.key === fetchKey
            ? contextState.error
            : "";

    const accounts = useMemo(
        () => (Array.isArray(context?.accounts) ? context.accounts : []),
        [context]
    );

    const selectedAccountId = accounts.some(
        (account) => account.platformAccountId === chosenAccountId
    )
        ? chosenAccountId
        : accounts[0]?.platformAccountId || "";

    async function handleDecision(decision) {
        if (
            !isAdmin ||
            !parsedParams.valid ||
            !context ||
            submittingRef.current
        ) {
            return;
        }

        if (decision === "approve" && !selectedAccountId) {
            setSubmitError(
                "Please select a Sandbox account before approving the connection."
            );
            return;
        }

        if (!isValidStrictRedirectUri(context.redirectUri)) {
            setSubmitError(
                "The verified Sandbox callback destination is unavailable. Please return to Social Connections and start a new connection."
            );
            return;
        }

        const verifiedRedirectUri = new URL(
            context.redirectUri.trim()
        ).toString();

        submittingRef.current = true;
        setSubmittingDecision(decision);
        setSubmitError("");

        const payload = {
            state: parsedParams.state,
            redirectUri: verifiedRedirectUri,
            decision,
        };

        if (decision === "approve") {
            payload.accountId = selectedAccountId;

            if (parsedParams.scopes.length > 0) {
                payload.scopes = parsedParams.scopes;
            }

            if (parsedParams.codeChallenge) {
                payload.codeChallenge = parsedParams.codeChallenge;
                if (parsedParams.codeChallengeMethod) {
                    payload.codeChallengeMethod =
                        parsedParams.codeChallengeMethod;
                }
            }
        }

        try {
            const result =
                await socialAccountService.authorizeSandboxConnection(payload);

            if (!mountedRef.current) {
                return;
            }

            const safeReturnPath = resolveSafeReturnPath(
                result?.redirectPath,
                decision
            );
            navigate(safeReturnPath, { replace: true });
        } catch (err) {
            submittingRef.current = false;
            if (mountedRef.current) {
                setSubmittingDecision(null);
                setSubmitError(
                    extractApiErrorMessage(
                        err,
                        decision === "approve"
                            ? "Unable to complete Sandbox authorization. Please start a new connection."
                            : "Unable to record Sandbox denial. Please return to Social Connections."
                    )
                );
            }
        }
    }

    const isSubmitting = submittingDecision !== null;
    const blockingError = !isAdmin
        ? "Only workspace administrators can authorize social account connections."
        : !parsedParams.valid
            ? parsedParams.error
            : loadError;

    return (
        <DashboardLayout title="Authorize Sandbox">
            <section className="dashboard-content m2-page m2-consent-page">
                <div className="m1-page-heading">
                    <div className="m1-eyebrow">SANDBOX OAUTH CONSENT</div>
                    <h1>Authorize Sandbox Account</h1>
                    <p className="muted">
                        Review the requested permissions and choose a simulated
                        Sandbox account to connect to{" "}
                        {workspace?.name || "your workspace"}.
                    </p>
                </div>

                <section
                    className="management-panel m2-consent-card"
                    aria-labelledby="m2-consent-heading"
                >
                    <div className="m2-consent-header">
                        <div className="m2-platform-title-row">
                            <h2 id="m2-consent-heading">
                                {context?.displayName || "Sandbox"} Integration
                            </h2>
                            <span className="m2-chip m2-chip-sandbox">
                                Sandbox
                            </span>
                        </div>
                        <Link
                            to="/social-accounts"
                            className="m2-consent-back-link"
                        >
                            ← Back to Social Connections
                        </Link>
                    </div>

                    {loading && (
                        <p className="muted m2-picker-state" role="status">
                            Verifying Sandbox authorization session...
                        </p>
                    )}

                    {!loading && blockingError && (
                        <div className="m2-consent-error-panel">
                            <div className="error-message" role="alert">
                                {blockingError}
                            </div>
                            <Link
                                to="/social-accounts"
                                className="m2-secondary-button m2-consent-back-button"
                            >
                                Return to Social Connections
                            </Link>
                        </div>
                    )}

                    {!loading && !blockingError && context && (
                        <>
                            <div className="m2-consent-meta">
                                <div>
                                    <span className="m2-consent-meta-label">
                                        Workspace
                                    </span>
                                    <strong>
                                        {workspace?.name || "Current workspace"}
                                    </strong>
                                </div>
                                <div>
                                    <span className="m2-consent-meta-label">
                                        Session expires
                                    </span>
                                    <strong>
                                        {formatExpiration(context.expiresAt)}
                                    </strong>
                                </div>
                            </div>

                            {parsedParams.scopes.length > 0 && (
                                <div className="m2-consent-section">
                                    <h3 className="m2-consent-section-title">
                                        Requested permissions
                                    </h3>
                                    <ul
                                        className="m2-capability-list"
                                        aria-label="Requested Sandbox permissions"
                                    >
                                        {parsedParams.scopes.map((scope) => (
                                            <li key={scope} className="m2-chip">
                                                {scope}
                                            </li>
                                        ))}
                                    </ul>
                                </div>
                            )}

                            <div className="m2-consent-section">
                                <fieldset
                                    className="m2-picker"
                                    disabled={isSubmitting}
                                >
                                    <legend className="m2-picker-legend">
                                        Select a Sandbox account to connect
                                    </legend>

                                    {accounts.length === 0 ? (
                                        <p className="muted m2-picker-state">
                                            No Sandbox accounts are available to
                                            connect.
                                        </p>
                                    ) : (
                                        <div className="m2-picker-list">
                                            {accounts.map((account) => {
                                                const accountId =
                                                    account.platformAccountId;
                                                const checked =
                                                    selectedAccountId ===
                                                    accountId;

                                                return (
                                                    <label
                                                        key={accountId}
                                                        className={`m2-picker-item ${
                                                            checked
                                                                ? "is-selected"
                                                                : ""
                                                        }`}
                                                    >
                                                        <input
                                                            type="radio"
                                                            name={
                                                                radioGroupName
                                                            }
                                                            value={accountId}
                                                            checked={checked}
                                                            disabled={
                                                                isSubmitting
                                                            }
                                                            onChange={() =>
                                                                setChosenAccountId(
                                                                    accountId
                                                                )
                                                            }
                                                        />

                                                        <div className="m2-picker-info">
                                                            <div className="m2-picker-title-row">
                                                                <strong>
                                                                    {
                                                                        account.accountName
                                                                    }
                                                                </strong>
                                                                <span className="m2-chip m2-chip-capitalize">
                                                                    {
                                                                        account.accountType
                                                                    }
                                                                </span>
                                                                {account.isMock && (
                                                                    <span className="m2-chip m2-chip-sandbox">
                                                                        Sandbox
                                                                    </span>
                                                                )}
                                                            </div>
                                                            {account.username && (
                                                                <div className="m2-picker-meta">
                                                                    <span>
                                                                        {
                                                                            account.username
                                                                        }
                                                                    </span>
                                                                </div>
                                                            )}
                                                        </div>
                                                    </label>
                                                );
                                            })}
                                        </div>
                                    )}
                                </fieldset>
                            </div>

                            {submitError && (
                                <div className="error-message" role="alert">
                                    {submitError}
                                </div>
                            )}

                            <div className="m2-consent-actions">
                                <button
                                    type="button"
                                    className="m2-primary-button"
                                    disabled={
                                        isSubmitting || !selectedAccountId
                                    }
                                    onClick={() => handleDecision("approve")}
                                >
                                    {submittingDecision === "approve"
                                        ? "Connecting..."
                                        : "Approve & Connect"}
                                </button>

                                <button
                                    type="button"
                                    className="m2-secondary-button"
                                    disabled={isSubmitting}
                                    onClick={() => handleDecision("deny")}
                                >
                                    {submittingDecision === "deny"
                                        ? "Denying..."
                                        : "Deny"}
                                </button>
                            </div>
                        </>
                    )}
                </section>
            </section>
        </DashboardLayout>
    );
}
