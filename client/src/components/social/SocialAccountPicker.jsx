import { useEffect, useId, useMemo, useRef, useState } from "react";
import socialAccountService, {
    extractApiErrorMessage,
} from "../../services/socialAccountService";
import AccountStatusBadge from "./AccountStatusBadge";
import "./SocialAccounts.css";

const PUBLISHABLE_STATUSES = new Set(["connected", "expiring"]);

function isAccountPublishable(account) {
    return Boolean(account && PUBLISHABLE_STATUSES.has(account.status));
}

function getAccountId(account) {
    const raw = account?._id ?? account?.id;
    return typeof raw === "string" ? raw.trim() : "";
}

export default function SocialAccountPicker({
    selectedIds = [],
    onChange,
    accounts: providedAccounts,
    multiple = true,
    onlyPublishable = true,
    hideUnavailable = false,
    platformFilter = "",
    disabled = false,
    label = "Target social accounts",
    emptyMessage = "No connected social accounts available in this workspace.",
}) {
    const groupName = useId();
    const isExternallyProvided = Array.isArray(providedAccounts);

    const [fetchState, setFetchState] = useState({
        key: null,
        accounts: [],
        error: "",
    });
    const [retryCount, setRetryCount] = useState(0);

    const requestIdRef = useRef(0);
    const inFlightRef = useRef(false);

    const normalizedPlatformFilter =
        typeof platformFilter === "string"
            ? platformFilter.trim().toLowerCase()
            : "";

    const fetchKey = isExternallyProvided
        ? null
        : `${normalizedPlatformFilter}|${retryCount}`;

    useEffect(() => {
        if (fetchKey === null) {
            requestIdRef.current += 1;
            inFlightRef.current = false;
            return undefined;
        }

        const currentRequestId = ++requestIdRef.current;
        inFlightRef.current = true;

        const filters = {};
        if (normalizedPlatformFilter) {
            filters.platform = normalizedPlatformFilter;
        }

        socialAccountService
            .getAccounts(filters)
            .then((data) => {
                if (requestIdRef.current !== currentRequestId) {
                    return;
                }
                inFlightRef.current = false;
                setFetchState({
                    key: fetchKey,
                    accounts: Array.isArray(data) ? data : [],
                    error: "",
                });
            })
            .catch((err) => {
                if (requestIdRef.current !== currentRequestId) {
                    return;
                }
                inFlightRef.current = false;
                setFetchState({
                    key: fetchKey,
                    accounts: [],
                    error: extractApiErrorMessage(
                        err,
                        "Unable to load connected social accounts."
                    ),
                });
            });

        return () => {
            if (requestIdRef.current === currentRequestId) {
                requestIdRef.current += 1;
                inFlightRef.current = false;
            }
        };
    }, [fetchKey, normalizedPlatformFilter]);

    const loading = !isExternallyProvided && fetchState.key !== fetchKey;
    const error =
        !isExternallyProvided && fetchState.key === fetchKey
            ? fetchState.error
            : "";

    const sourceAccounts = useMemo(
        () =>
            isExternallyProvided
                ? providedAccounts
                : fetchState.key === fetchKey
                    ? fetchState.accounts
                    : [],
        [isExternallyProvided, providedAccounts, fetchState, fetchKey]
    );

    const safeSelectedIds = useMemo(
        () =>
            Array.isArray(selectedIds)
                ? selectedIds
                      .filter(
                          (id) =>
                              typeof id === "string" && id.trim().length > 0
                      )
                      .map((id) => id.trim())
                : [],
        [selectedIds]
    );

    const selectedSet = useMemo(
        () => new Set(safeSelectedIds),
        [safeSelectedIds]
    );

    const visibleAccounts = useMemo(() => {
        return sourceAccounts.filter((account) => {
            if (!account || typeof account !== "object") {
                return false;
            }

            if (
                normalizedPlatformFilter &&
                account.platform !== normalizedPlatformFilter
            ) {
                return false;
            }

            if (
                onlyPublishable &&
                hideUnavailable &&
                !isAccountPublishable(account) &&
                !selectedSet.has(getAccountId(account))
            ) {
                return false;
            }

            return true;
        });
    }, [
        sourceAccounts,
        normalizedPlatformFilter,
        onlyPublishable,
        hideUnavailable,
        selectedSet,
    ]);

    function handleRetry() {
        if (isExternallyProvided || inFlightRef.current) {
            return;
        }
        inFlightRef.current = true;
        setRetryCount((count) => count + 1);
    }

    function handleToggle(accountId, itemDisabled) {
        if (
            disabled ||
            itemDisabled ||
            typeof onChange !== "function" ||
            typeof accountId !== "string" ||
            accountId.length === 0
        ) {
            return;
        }

        if (!multiple) {
            onChange([accountId]);
            return;
        }

        if (selectedSet.has(accountId)) {
            onChange(safeSelectedIds.filter((id) => id !== accountId));
        } else {
            onChange([...safeSelectedIds, accountId]);
        }
    }

    function handleClearSelection() {
        if (
            disabled ||
            typeof onChange !== "function" ||
            safeSelectedIds.length === 0
        ) {
            return;
        }
        onChange([]);
    }

    return (
        <fieldset className="m2-picker" disabled={disabled}>
            <legend className="m2-picker-legend">{label}</legend>

            {loading && (
                <p className="muted m2-picker-state" role="status">
                    Loading social accounts...
                </p>
            )}

            {!loading && error && (
                <div className="error-message m2-picker-error" role="alert">
                    <span>{error}</span>
                    {!isExternallyProvided && (
                        <button
                            type="button"
                            className="m2-secondary-button"
                            onClick={handleRetry}
                        >
                            Retry
                        </button>
                    )}
                </div>
            )}

            {!loading && !error && visibleAccounts.length === 0 && (
                <p className="muted m2-picker-state">{emptyMessage}</p>
            )}

            {!loading && !error && visibleAccounts.length > 0 && (
                <>
                    {!multiple && safeSelectedIds.length > 0 && !disabled && (
                        <div className="m2-picker-actions">
                            <button
                                type="button"
                                className="m2-picker-clear"
                                onClick={handleClearSelection}
                            >
                                Clear selection
                            </button>
                        </div>
                    )}

                    <div className="m2-picker-list">
                        {visibleAccounts.map((account, index) => {
                            const accountId = getAccountId(account);
                            const hasValidId = accountId.length > 0;
                            const publishable = isAccountPublishable(account);
                            const checked =
                                hasValidId && selectedSet.has(accountId);
                            const itemDisabled =
                                disabled ||
                                !hasValidId ||
                                (onlyPublishable && !publishable && !checked);

                            return (
                                <label
                                    key={
                                        accountId ||
                                        `invalid-account-${index}`
                                    }
                                    className={`m2-picker-item ${
                                        checked ? "is-selected" : ""
                                    } ${itemDisabled ? "is-disabled" : ""}`}
                                >
                                    <input
                                        type={multiple ? "checkbox" : "radio"}
                                        name={multiple ? undefined : groupName}
                                        checked={checked}
                                        disabled={itemDisabled}
                                        onChange={() =>
                                            handleToggle(
                                                accountId,
                                                itemDisabled
                                            )
                                        }
                                    />

                                    <div className="m2-picker-info">
                                        <div className="m2-picker-title-row">
                                            <strong>
                                                {account.accountName}
                                            </strong>
                                            <span className="m2-chip m2-chip-capitalize">
                                                {account.platform}
                                            </span>
                                            {account.isMock && (
                                                <span className="m2-chip m2-chip-sandbox">
                                                    Sandbox
                                                </span>
                                            )}
                                        </div>
                                        <div className="m2-picker-meta">
                                            {account.username && (
                                                <span>{account.username}</span>
                                            )}
                                            {onlyPublishable &&
                                                !publishable && (
                                                    <span className="m2-picker-unavailable">
                                                        {checked
                                                            ? "Unavailable — deselect or reconnect before publishing"
                                                            : "Reconnect required before publishing"}
                                                    </span>
                                                )}
                                        </div>
                                    </div>

                                    <AccountStatusBadge
                                        status={account.status}
                                    />
                                </label>
                            );
                        })}
                    </div>
                </>
            )}
        </fieldset>
    );
}
