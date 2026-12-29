import { useEffect, useState } from "react";

import DashboardLayout from "../layouts/DashboardLayout";
import { useAuth } from "../hooks/useAuth";
import { getMediaAssets } from "../services/mediaService";

import MediaUpload from "../components/media/MediaUpload";
import MediaCard from "../components/media/MediaCard";
import MediaFilters from "../components/media/MediaFilters";
import MediaPagination from "../components/media/MediaPagination";

const DEFAULT_FILTERS = {
    search: "",
    type: "all",
    folder: "",
    tag: "",
    sort: "newest",
};

const PAGE_SIZE = 12;

export default function MediaLibrary() {
    const { user, workspace } = useAuth();

    const [media, setMedia] = useState([]);
    const [total, setTotal] = useState(0);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState("");
    const [success, setSuccess] = useState("");
    const [reloadKey, setReloadKey] = useState(0);

    const [filters, setFilters] = useState(DEFAULT_FILTERS);
    const [page, setPage] = useState(1);

    const [pagination, setPagination] = useState({
        page: 1,
        limit: PAGE_SIZE,
        total: 0,
        totalPages: 0,
        hasNextPage: false,
        hasPreviousPage: false,
    });

    const canUpload = ["admin", "editor"].includes(user.role);
    const canEdit = ["admin", "editor"].includes(user.role);
    const canDelete = user.role === "admin";

    useEffect(() => {
        const controller = new AbortController();

        async function loadMedia() {
            try {
                const [response, workspaceTotal] =
                    await Promise.all([
                        getMediaAssets({
                            ...filters,
                            page,
                            limit: PAGE_SIZE,
                            signal: controller.signal,
                        }),

                        getMediaAssets({
                            page: 1,
                            limit: 1,
                            signal: controller.signal,
                        }),
                    ]);

                if (controller.signal.aborted) return;

                const lastPage = Math.max(
                    1,
                    response.pagination.totalPages
                );

                if (page > lastPage) {
                    setPage(lastPage);
                    return;
                }

                setMedia(response.data);
                setPagination(response.pagination);
                setTotal(workspaceTotal.pagination.total);
                setError("");
                setLoading(false);
            } catch (error) {
                if (!controller.signal.aborted) {
                    setError(
                        error.response?.data?.message ||
                        "Unable to load media library."
                    );

                    setLoading(false);
                }
            }
        }

        loadMedia();

        return () => controller.abort();
    }, [filters, page, reloadKey, workspace?._id]);

    function handleRefresh() {
        setLoading(true);
        setError("");
        setReloadKey((previous) => previous + 1);
    }

    function handleApplyFilters(nextFilters) {
        setLoading(true);
        setError("");
        setPage(1);
        setFilters(nextFilters);
    }

    function handlePageChange(nextPage) {
        if (
            nextPage < 1 ||
            nextPage > pagination.totalPages ||
            nextPage === page
        ) {
            return;
        }

        setLoading(true);
        setError("");
        setPage(nextPage);
    }

    function handleUploaded() {
        setPage(1);
        handleRefresh();
    }

    function handleUpdated() {
        setSuccess("Media details updated successfully.");
        handleRefresh();
    }

    function handleDeleted() {
        setSuccess("Media deleted successfully.");
        handleRefresh();
    }

    return (
        <DashboardLayout title="Media Library">
            <div className="m1-page-heading">
                <div className="m1-eyebrow">
                    WORKSPACE MEDIA
                </div>

                <h1>Media Library</h1>

                <p className="muted">
                    Manage images and videos in your workspace.
                </p>
            </div>

            <div className="dashboard-grid">
                <article className="info-card">
                    <h2>Total media assets</h2>

                    <div className="m1-stat">
                        {loading || error ? "—" : total}
                    </div>

                    <p className="muted">
                        Files in your workspace
                    </p>
                </article>

                <article className="info-card">
                    <h2>Workspace</h2>

                    <div className="m1-stat">
                        {workspace?.name}
                    </div>

                    <p className="muted">
                        {workspace?.type}
                    </p>
                </article>

                <article className="info-card">
                    <h2>Media access</h2>

                    <div className="m1-stat">
                        {user.role}
                    </div>

                    <p className="muted">
                        {canDelete
                            ? "Full media management"
                            : canUpload && canEdit
                                ? "Upload and edit media"
                                : "View and download media"}
                    </p>
                </article>
            </div>

            {canUpload && (
                <MediaUpload onUploaded={handleUploaded} />
            )}

            <section className="management-panel">
                <h2>Workspace media</h2>

                <p className="muted">
                    Browse your uploaded images and videos.
                </p>

                <MediaFilters
                    onApply={handleApplyFilters}
                />

                <button
                    type="button"
                    className="m4-button-secondary"
                    onClick={handleRefresh}
                    disabled={loading}
                >
                    {loading ? "Loading..." : "Refresh media"}
                </button>
                
                {success && (
                    <div
                        className="success-message"
                        role="status"
                    >
                        {success}
                    </div>
                )}

                {error && (
                    <div
                        className="error-message"
                        role="alert"
                    >
                        {error}
                    </div>
                )}

                {loading && (
                    <p role="status">
                        Loading media library...
                    </p>
                )}

                {!loading && !error && media.length === 0 && (
                    <p className="muted">
                        No media files match your search or filters.
                    </p>
                )}

                {!loading && !error && media.length > 0 && (
                    <>
                        <div className="m4-media-grid">
                            {media.map((asset) => (
                                <MediaCard
                                    key={asset._id}
                                    asset={asset}
                                    canEdit={canEdit}
                                    canDelete={canDelete}
                                    onUpdated={handleUpdated}
                                    onDeleted={handleDeleted}

                                />
                            ))}
                        </div>

                        <MediaPagination
                            pagination={pagination}
                            onPageChange={handlePageChange}
                            loading={loading}
                        />
                    </>
                )}
            </section>
        </DashboardLayout>
    );
}
