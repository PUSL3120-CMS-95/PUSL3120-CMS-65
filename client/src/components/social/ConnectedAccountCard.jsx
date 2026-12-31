import { useState } from "react";
import AccountStatusBadge from "./AccountStatusBadge";
import "./SocialAccounts.css";

function formatTimestamp(value, emptyText = "Never") {
    if (!value) {
        return emptyText;
    }

    const parsed = new Date(value);
    if (Number.isNaN(parsed.getTime())) {
        return emptyText;
    }

    return parsed.toLocaleString();
}

function isSafeHttpUrl(url) {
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

function getInitials(name) {
    if (typeof name !== "string" || name.trim().length === 0) {
        return "SA";
    }

    return name
        .trim()
        .split(/\s+/)
        .slice(0, 2)
        .map((part) => part[0].toUpperCase())
        .join("");
}

export default function ConnectedAccountCard({
    account,
    platformCapabilities,
    canManage = false,
    busyAction = null,
    isAnyBusy = false,
    onCheckHealth,
    onRefreshToken,
    onDisconnect,
}) {
    const [failedAvatarUrl, setFailedAvatarUrl] = useState(null);

    const accountId = account?._id || account?.id;
    const isDisconnected = account?.status === "disconnected";
    const supportsRefresh = Boolean(
        platformCapabilities?.oauth?.supportsRefreshToken
    );
    const supportsHealth = Boolean(
        platformCapabilities?.health?.supportsHealthCheck
    );

    const showAvatar =
        isSafeHttpUrl(account?.avatarUrl) &&
        failedAvatarUrl !== account.avatarUrl;
    const safeProfileUrl = isSafeHttpUrl(account?.profileUrl)
        ? account.profileUrl.trim()
        : null;

    return (
        <article className="m2-account-card">
            <div className="m2-account-main">
                <div className="m2-account-identity">
                    <div className="m2-account-avatar" aria-hidden="true">
                        {showAvatar ? (
                            <img
                                src={account.avatarUrl.trim()}
                                alt=""
                                onError={() =>
                                    setFailedAvatarUrl(account.avatarUrl)
                                }
                            />
                        ) : (
                            <span>{getInitials(account?.accountName)}</span>
                        )}
                    </div>

                    <div className="m2-account-headings">
                        <div className="m2-account-title-row">
                            <h3>{account?.accountName}</h3>
                            <AccountStatusBadge status={account?.status} />
                        </div>

                        <div className="m2-account-subrow">
                            {account?.username && (
                                <span className="m2-account-username">
                                    {account.username}
                                </span>
                            )}
                            <span className="m2-chip m2-chip-capitalize">
                                {account?.platform}
                            </span>
                            {account?.accountType && (
                                <span className="m2-chip m2-chip-capitalize">
                                    {account.accountType}
                                </span>
                            )}
                            {account?.isMock && (
                                <span className="m2-chip m2-chip-sandbox">
                                    Sandbox
                                </span>
                            )}
                        </div>
                    </div>
                </div>

                {safeProfileUrl && (
                    <a
                        href={safeProfileUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="m2-profile-link"
                        aria-label={`View ${account?.accountName || "account"} profile (opens in a new tab)`}
                    >
                        View profile <span aria-hidden="true">↗</span>
                    </a>
                )}
            </div>

            <dl className="m2-account-meta-grid">
                <div>
                    <dt>Last health check</dt>
                    <dd>
                        {formatTimestamp(
                            account?.lastHealthCheckAt,
                            "Not checked yet"
                        )}
                    </dd>
                </div>
                <div>
                    <dt>Last synced</dt>
                    <dd>{formatTimestamp(account?.lastSyncedAt, "Never")}</dd>
                </div>
                <div>
                    <dt>Token expiry</dt>
                    <dd>
                        {isDisconnected
                            ? "Cleared"
                            : formatTimestamp(
                                account?.tokenExpiresAt,
                                "Not specified"
                            )}
                    </dd>
                </div>
            </dl>

            {account?.lastError && (
                <p className="m2-account-error">{account.lastError}</p>
            )}

            {canManage && (
                <div className="m2-account-actions">
                    {supportsHealth && (
                        <button
                            type="button"
                            className="m2-secondary-button"
                            disabled={isAnyBusy || isDisconnected}
                            onClick={() => {
                                if (typeof onCheckHealth === "function") {
                                    onCheckHealth(account);
                                }
                            }}
                            aria-label={`Check health for ${account?.accountName}`}
                        >
                            {busyAction === `health:${accountId}`
                                ? "Checking..."
                                : "Check health"}
                        </button>
                    )}

                    {supportsRefresh && (
                        <button
                            type="button"
                            className="m2-secondary-button"
                            disabled={isAnyBusy || isDisconnected}
                            onClick={() => {
                                if (typeof onRefreshToken === "function") {
                                    onRefreshToken(account);
                                }
                            }}
                            aria-label={`Refresh token for ${account?.accountName}`}
                        >
                            {busyAction === `refresh:${accountId}`
                                ? "Refreshing..."
                                : "Refresh token"}
                        </button>
                    )}

                    <button
                        type="button"
                        className="danger-button m2-danger-button"
                        disabled={isAnyBusy || isDisconnected}
                        onClick={() => {
                            if (typeof onDisconnect === "function") {
                                onDisconnect(account);
                            }
                        }}
                        aria-label={`Disconnect ${account?.accountName}`}
                    >
                        {busyAction === `disconnect:${accountId}`
                            ? "Disconnecting..."
                            : isDisconnected
                                ? "Disconnected"
                                : "Disconnect"}
                    </button>
                </div>
            )}
        </article>
    );
}
