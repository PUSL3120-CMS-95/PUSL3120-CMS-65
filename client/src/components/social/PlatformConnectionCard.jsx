import "./SocialAccounts.css";

function buildCapabilitySummary(platformInfo) {
    const items = [];

    if (platformInfo?.oauth?.requiresPkce) {
        items.push("PKCE required");
    }
    if (platformInfo?.oauth?.supportsRefreshToken) {
        items.push("Token refresh");
    }
    if (platformInfo?.oauth?.supportsTokenRevocation) {
        items.push("Remote revoke");
    }
    if (platformInfo?.health?.supportsHealthCheck) {
        items.push("Health checks");
    }
    if (platformInfo?.publishing?.supportsPublishing === true) {
        items.push("Publishing");
    }
    if (
        Number.isInteger(platformInfo?.publishing?.maxTextLength) &&
        platformInfo.publishing.maxTextLength > 0
    ) {
        items.push(`Max ${platformInfo.publishing.maxTextLength} chars`);
    }

    return items;
}

export default function PlatformConnectionCard({
    platformInfo,
    connectedCount = 0,
    canManage = false,
    isConnecting = false,
    isAnyBusy = false,
    onConnect,
}) {
    const platformId = platformInfo?.platform || "";
    const displayName = platformInfo?.displayName || platformId;
    const isSandbox = Boolean(platformInfo?.isSandbox);
    const isConfigured = Boolean(platformInfo?.configured);
    const capabilitySummary = buildCapabilitySummary(platformInfo);

    const connectDisabled = !isConfigured || isAnyBusy;

    return (
        <article className="info-card m2-platform-card">
            <div className="m2-platform-header">
                <div>
                    <div className="m2-platform-title-row">
                        <h3>{displayName}</h3>
                        {isSandbox && (
                            <span className="m2-chip m2-chip-sandbox">
                                Sandbox
                            </span>
                        )}
                    </div>
                    <p className="muted m2-platform-subtitle">
                        {connectedCount === 0
                            ? "No accounts connected"
                            : connectedCount === 1
                                ? "1 account connected"
                                : `${connectedCount} accounts connected`}
                    </p>
                </div>

                <span
                    className={`m2-config-badge ${
                        isConfigured ? "is-ready" : "is-unconfigured"
                    }`}
                >
                    {isConfigured ? "Ready" : "Not configured"}
                </span>
            </div>

            {capabilitySummary.length > 0 && (
                <ul
                    className="m2-capability-list"
                    aria-label={`${displayName} capabilities`}
                >
                    {capabilitySummary.map((item) => (
                        <li key={item} className="m2-chip">
                            {item}
                        </li>
                    ))}
                </ul>
            )}

            <div className="m2-platform-footer">
                {canManage ? (
                    <>
                        <button
                            type="button"
                            className="m2-primary-button"
                            disabled={connectDisabled}
                            onClick={() => {
                                if (typeof onConnect === "function") {
                                    onConnect(platformId);
                                }
                            }}
                        >
                            {isConnecting
                                ? `Connecting ${displayName}...`
                                : `Connect ${displayName}`}
                        </button>
                        {!isConfigured && (
                            <p className="m2-helper-text">
                                Provider credentials are not configured on the
                                server.
                            </p>
                        )}
                    </>
                ) : (
                    <p className="m2-helper-text">
                        Only workspace administrators can connect social
                        accounts.
                    </p>
                )}
            </div>
        </article>
    );
}
