
import { useState } from "react";

import "./MediaFilters.css";

export default function MediaFilters({ onApply }) {
    const [search, setSearch] = useState("");
    const [type, setType] = useState("all");
    const [folder, setFolder] = useState("");
    const [tag, setTag] = useState("");
    const [sort, setSort] = useState("newest");

    function handleSubmit(event) {
        event.preventDefault();

        onApply({
            search: search.trim(),
            type,
            folder: folder.trim(),
            tag: tag.trim(),
            sort,
        });
    }

    function handleClear() {
        setSearch("");
        setType("all");
        setFolder("");
        setTag("");
        setSort("newest");

        onApply({
            search: "",
            type: "all",
            folder: "",
            tag: "",
            sort: "newest",
        });
    }

    return (
        <form
            className="m4-filters"
            onSubmit={handleSubmit}
        >
            <div className="m4-filter-search">
                <label htmlFor="m4-search">
                    Search media
                </label>

                <input
                    id="m4-search"
                    type="search"
                    placeholder="Search by filename, alt text or tags..."
                    value={search}
                    onChange={(event) =>
                        setSearch(event.target.value)
                    }
                />
            </div>

            <div className="m4-filter-grid">
                <div className="m4-filter-field">
                    <label htmlFor="m4-type">
                        Media type
                    </label>

                    <select
                        id="m4-type"
                        value={type}
                        onChange={(event) =>
                            setType(event.target.value)
                        }
                    >
                        <option value="all">All media</option>
                        <option value="image">Images</option>
                        <option value="video">Videos</option>
                    </select>
                </div>

                <div className="m4-filter-field">
                    <label htmlFor="m4-folder">
                        Folder
                    </label>

                    <input
                        id="m4-folder"
                        type="text"
                        placeholder="All folders"
                        value={folder}
                        onChange={(event) =>
                            setFolder(event.target.value)
                        }
                    />
                </div>

                <div className="m4-filter-field">
                    <label htmlFor="m4-tag">
                        Tag
                    </label>

                    <input
                        id="m4-tag"
                        type="text"
                        placeholder="All tags"
                        value={tag}
                        onChange={(event) =>
                            setTag(event.target.value)
                        }
                    />
                </div>

                <div className="m4-filter-field">
                    <label htmlFor="m4-sort">
                        Sort by
                    </label>

                    <select
                        id="m4-sort"
                        value={sort}
                        onChange={(event) =>
                            setSort(event.target.value)
                        }
                    >
                        <option value="newest">
                            Newest first
                        </option>

                        <option value="oldest">
                            Oldest first
                        </option>
                    </select>
                </div>
            </div>

            <div className="m4-filter-actions">
                <button
                    type="button"
                    className="m4-button-secondary"
                    onClick={handleClear}
                >
                    Clear filters
                </button>

                <button
                    type="submit"
                    className="m4-button"
                >
                    Apply filters
                </button>
            </div>
        </form>
    );
}
