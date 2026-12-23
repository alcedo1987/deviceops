import React from "react";
import { ArtifactCatalog } from "../shared/ArtifactPicker.jsx";
import { consoleHref } from "../shell/route.mjs";
import { FileLibraryHeader } from "./FileLibraryHeader.jsx";

export function Files({ session, params = {}, reportAccessFailure, changeURL }) {
  const { identity, version: scopeGeneration } = session;
  function changeFilters(filters) {
    const href = consoleHref("files", "published", filters);
    if (href) changeURL?.(href, true);
  }

  return <section className="file-library-page artifact-files-page" aria-labelledby="artifact-files-title">
    <ArtifactCatalog key={scopeGeneration} {...{ identity, params, scopeGeneration, reportAccessFailure, changeFilters }}
      renderHeader={actions => <FileLibraryHeader tab="published" session={session}>{actions}</FileLibraryHeader>}/>
  </section>;
}
