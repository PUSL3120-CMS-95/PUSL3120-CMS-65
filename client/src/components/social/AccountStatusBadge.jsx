import "./SocialAccounts.css";

const STATUS_META = Object.freeze({
    connected: {
        label: "Connected",
        variant: "connected",
    },
    expiring: {
        label: "Expiring soon",
        variant: "expiring",
    },
    expired: {
        label: "Expired",
        variant: "expired",
    },
    revoked: {
        label: "Revoked",
        variant: "revoked",
    },
    error: {
        label: "Needs attention",
        variant: "error",
    },
    disconnected: {
        label: "Disconnected",
        variant: "disconnected",
    },
});

export default function AccountStatusBadge({ status }) {
    const normalized =
        typeof status === "string" ? status.trim().toLowerCase() : "";
    const meta = STATUS_META[normalized] || {
        label: "Unknown",
        variant: "disconnected",
    };

    return (
        <span
            className={`m2-status-badge m2-status-${meta.variant}`}
            aria-label={`Account status: ${meta.label}`}
        >
            <span className="m2-status-dot" aria-hidden="true" />
            <span>{meta.label}</span>
        </span>
    );
}
