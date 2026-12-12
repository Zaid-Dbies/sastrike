import React from "react";

export default function App({ bio }) {
    // Intentionally vulnerable: unsanitized HTML injection (fixture only).
    return (
        <div className="app">
            <h1>Profile</h1>
            <div dangerouslySetInnerHTML={{ __html: bio }} />
        </div>
    );
}
