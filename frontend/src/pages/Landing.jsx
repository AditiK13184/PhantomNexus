import { Link } from 'react-router-dom';

const features = [
  {
    title: 'Adaptive Trust Scoring',
    description:
      'Track each device with a continuous trust score that reacts to drift, anomaly bursts, and peer behavior shifts in near real time.',
  },
  {
    title: 'Botnet Recruitment Detection',
    description:
      'Surface early-stage compromise signals before full command-and-control lock-in by correlating behavior vectors and outbound patterns.',
  },
  {
    title: 'Graph-Powered Threat Context',
    description:
      'Visualize blast radius and suspicious relationships through a dynamic network map built for SOC triage workflows.',
  },
  {
    title: 'Device-Level Investigation',
    description:
      'Open deep technical investigations with anomaly decomposition, peer correlations, trust gating state, and actionable mitigation clues.',
  },
  {
    title: 'SOC-Ready Explainability',
    description:
      'Convert model output into clear, structured narratives so analysts can move from alert to decision with less friction.',
  },
  {
    title: 'Exportable Security Reports',
    description:
      'Generate downloadable PDF reports per device to document evidence, risk rationale, and recommended response steps.',
  },
];

export default function Landing() {
  return (
    <div className="space-y-8">
      <section className="landing-hero relative overflow-hidden rounded-[2rem] p-6 sm:p-10 lg:p-12">
        <div className="landing-hero-glow landing-hero-glow-primary" />
        <div className="landing-hero-glow landing-hero-glow-secondary" />
        <div className="relative z-10 grid items-center gap-10 lg:grid-cols-[1.15fr_0.85fr]">
          <div>
            <div className="eyebrow"><span className="eyebrow-line" /> Autonomous IoT defense</div>
            <h1 className="mt-5 max-w-3xl font-display text-4xl font-semibold leading-[1.08] tracking-tight sm:text-5xl lg:text-6xl">
              See the signal.
              <span className="hero-title-accent"> Stop the spread.</span>
            </h1>
            <p className="mt-5 max-w-2xl text-base leading-7 soft-label sm:text-lg">
              Detect botnet recruitment before it becomes a network-wide compromise. One clear view of device trust,
              emerging anomalies, and the connections that matter.
            </p>
            <div className="mt-8 flex flex-wrap items-center gap-3">
              <Link className="btn-accent inline-flex items-center rounded-xl px-5 py-3.5 text-sm font-semibold" to="/dashboard">
                Open command dashboard
              </Link>
              <Link className="btn-quiet rounded-xl px-5 py-3.5 text-sm font-semibold" to="/devices">
                Explore fleet
              </Link>
            </div>
            <div className="mt-9 flex flex-wrap gap-x-6 gap-y-3">
              {['Behavior-led detection', 'Explainable risk', 'Live investigation'].map((item) => (
                <span key={item} className="hero-proof"><span className="hero-proof-dot" />{item}</span>
              ))}
            </div>
          </div>
          <div className="hero-visual" aria-hidden="true">
            <div className="hero-visual-top">
              <span>NETWORK MAP / VISUAL PREVIEW</span>
              <span className="hero-visual-tag">THREAT SURFACE</span>
            </div>
            <div className="radar-stage">
              <div className="radar-ring radar-ring-outer" />
              <div className="radar-ring radar-ring-middle" />
              <div className="radar-ring radar-ring-inner" />
              <div className="radar-crosshair radar-crosshair-x" />
              <div className="radar-crosshair radar-crosshair-y" />
              <div className="radar-sweep" />
              <div className="radar-core"><span>PN</span></div>
              <span className="radar-node radar-node-one" />
              <span className="radar-node radar-node-two" />
              <span className="radar-node radar-node-three" />
              <span className="radar-node radar-node-four" />
              <span className="radar-link radar-link-one" />
              <span className="radar-link radar-link-two" />
              <span className="radar-link radar-link-three" />
            </div>
            <div className="hero-visual-footer">
              <div><span className="hero-visual-label">TRUST ENGINE</span><strong>Behavioral analysis</strong></div>
              <span className="hero-signal-bars"><i /><i /><i /><i /><i /><i /><i /><i /></span>
            </div>
          </div>
        </div>
      </section>

      <section className="space-y-4">
        <div className="flex items-end justify-between gap-4">
          <div>
            <div className="eyebrow"><span className="eyebrow-line" /> Platform capabilities</div>
            <h2 className="mt-3 font-display text-3xl font-semibold tracking-tight">Clarity from signal to response</h2>
            <p className="mt-2 max-w-2xl text-sm soft-label">A focused toolkit to help analysts move from early warning to confident action.</p>
          </div>
        </div>

        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {features.map((feature, index) => (
            <article key={feature.title} className="feature-card group rounded-3xl p-6">
              <div className="mb-5 flex items-center justify-between">
                <span className="feature-index">0{index + 1}</span>
              </div>
              <h3 className="font-display text-xl font-semibold text-white">{feature.title}</h3>
              <p className="mt-3 text-sm leading-6 soft-label">{feature.description}</p>
            </article>
          ))}
        </div>
      </section>
    </div>
  );
}
