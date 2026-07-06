export interface ImaEntry {
  label: string;
  detail: string;
  digest: string;
}

export interface ModuleMeasurementAnnotation {
  digest: string;
  event_name: string;
  module: string;
  path: string;
}

export interface ModuleXrefLike {
  measurement_annotations: ModuleMeasurementAnnotation[];
}

export interface DisplayEntry extends ImaEntry {
  annotation?: ModuleMeasurementAnnotation;
  bufferLoad: boolean;
  displayLabel: string;
}

export function matchPcr(label: string, filterNum: number): boolean {
  const m = label.match(/PCR[= ](\d+)/);
  return m ? parseInt(m[1]) === filterNum : true;
}

export function buildDisplayEntries(
  entries: ImaEntry[],
  xref: ModuleXrefLike | null,
): DisplayEntry[] {
  const annotationsByDigest = new Map(
    xref?.measurement_annotations.map((annotation) => [annotation.digest, annotation]) ?? [],
  );
  const initModuleAnnotations =
    xref?.measurement_annotations.filter((annotation) => annotation.event_name === "init_module") ?? [];

  let bufferLoadIndex = 0;

  return entries.map((entry) => {
    const bufferLoad = entry.label.includes("module-load buffer");
    const annotation = bufferLoad
      ? initModuleAnnotations[bufferLoadIndex++]
      : xref
        ? annotationsByDigest.get(entry.digest)
        : undefined;
    const displayLabel =
      bufferLoad && annotation
        ? `${entry.label.replace(/ BUFFER LOAD$/, "")} \"${annotation.module}\" (${annotation.path})`
        : entry.label;

    return {
      ...entry,
      annotation,
      bufferLoad,
      displayLabel,
    };
  });
}
