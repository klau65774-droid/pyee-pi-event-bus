interface PipelineStage {
  title: string;
  detail: string;
}

const STAGES: PipelineStage[] = [
  { title: "1. Admission Gate", detail: "RFC-8259 & anti-pickle" },
  { title: "2. Priority Lanes", detail: "Critical / Inference / Tel" },
  { title: "3. 4 GB & 80C Guard", detail: "2,560 MB cap & shedding" },
  { title: "4. WAL & Isolation", detail: "synchronous=FULL & breaker" },
];

export function PipelineStrip() {
  return (
    <section className="pipeline-strip" aria-label="Edge event bus pipeline stages">
      {STAGES.map((stage) => (
        <div key={stage.title} className="pipe-stage">
          <div className="pipe-title">{stage.title}</div>
          <div className="pipe-detail">{stage.detail}</div>
        </div>
      ))}
    </section>
  );
}
