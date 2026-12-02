"""Deterministic persistent index of current resource versions, with exact source refs."""

import json
import sqlite3

from platform_reporting.common import canonical


class DocumentIndex:
    def __init__(self, path, store):
        self.store = store
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS documents(path TEXT PRIMARY KEY, ref TEXT, text TEXT)")

    def rebuild(self, scope="/"):
        refs = []
        current = self.store.catalog(scope)
        with self.db:
            self.db.execute("DELETE FROM documents WHERE path LIKE ?", (scope + "%",))
            for meta in current:
                ref = self.store.ref(meta)
                content = self.store.read(ref).decode("utf-8", errors="replace")
                self.db.execute(
                    "INSERT OR REPLACE INTO documents VALUES(?,?,?)",
                    (meta["path"], canonical(ref).decode(), content),
                )
                refs.append(ref)
        return refs

    def candidates(self, query, scope):
        self.rebuild(scope)
        result = []
        for path, ref, text in self.db.execute("SELECT path,ref,text FROM documents ORDER BY path"):
            if not path.startswith(scope):
                continue
            offset = text.lower().find(query.lower())
            if offset >= 0:
                result.append((self.store.resolve(json.loads(ref)), text, offset))
        return result

    def close(self):
        self.db.close()
