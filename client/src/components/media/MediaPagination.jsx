
export default function MediaPagination({
    pagination,
    onPageChange,
    loading,
}) {
    const {
        page,
        limit,
        total,
        totalPages,
        hasNextPage,
        hasPreviousPage,
    } = pagination;

    if (total === 0) return null;

    const start = (page - 1) * limit + 1;
    const end = Math.min(page * limit, total);

    return (
        <nav
            className="m4-pagination"
            aria-label="Media pagination"
        >
            <p className="muted">
                Showing {start}–{end} of {total} assets
            </p>

            <div className="m4-pagination-controls">
                <button
                    type="button"
                    className="m4-button-secondary"
                    disabled={loading || !hasPreviousPage}
                    onClick={() => onPageChange(page - 1)}
                >
                    Previous
                </button>

                <span aria-live="polite">
                    Page {page} of {totalPages}
                </span>

                <button
                    type="button"
                    className="m4-button-secondary"
                    disabled={loading || !hasNextPage}
                    onClick={() => onPageChange(page + 1)}
                >
                    Next
                </button>
            </div>
        </nav>
    );
}
