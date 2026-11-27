import { useIdentity } from "../identity";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { portalApi } from "../api";
import type {
  CatalogScenario,
  Channel,
  ChannelAvailability,
  ChannelOutcome,
  DeliveryStatus,
  NotificationConfig,
  NotificationSettings,
  OutboxEntry,
} from "../types";
import {
  Badge,
  Button,
  Card,
  Field,
  LoadingState,
  MessageBar,
  ViewHeader,
  sentenceCase,
  type BadgeVariant,
} from "../ui";

function scenarioOf(entry: OutboxEntry): string {
  return entry.scenario ?? "Unlabeled";
}

type LoadState = "loading" | "ready" | "error";

// The same page length as the Plans list, so record lists page alike.
const PAGE_SIZE = 10;

const deliveryPresentation: Record<DeliveryStatus, { label: string; variant: BadgeVariant }> = {
  delivered: { label: "Delivered", variant: "success" },
  pending: { label: "Retrying", variant: "warning" },
  sending: { label: "Sending", variant: "info" },
  failed: { label: "Failed", variant: "error" },
  not_sent: { label: "Not sent", variant: "warning" },
};

// Someone was told: the channel took it.
const told = (outcome: ChannelOutcome | null): boolean => outcome !== null && outcome.status === "delivered";

/** A channel's badge says what its latest notification met, never what it might do. */
function channelBadge(availability: ChannelAvailability): { label: string; variant: BadgeVariant } {
  if (availability.last) return deliveryPresentation[availability.last.status];
  return availability.ready ? { label: "Nothing sent yet", variant: "neutral" } : { label: "Can't send", variant: "warning" };
}

function destination(config: NotificationConfig, channel: Channel): string {
  return channel === "teams" ? config.teams_webhook_host : config.webhook_host;
}

export function MonitorView() {
  const identity = useIdentity();
  const isAdmin = identity?.role === "admin";
  const [config, setConfig] = useState<NotificationConfig | null>(null);
  const [outbox, setOutbox] = useState<OutboxEntry[]>([]);
  const [tracking, setTracking] = useState<CatalogScenario | null>(null);
  const [sourceFilter, setSourceFilter] = useState("all");
  const [page, setPage] = useState(0);
  const [busy, setBusy] = useState(false);
  const [teamsUrl, setTeamsUrl] = useState("");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [configLoadState, setConfigLoadState] = useState<LoadState>("loading");
  const [outboxLoadState, setOutboxLoadState] = useState<LoadState>("loading");
  const [configError, setConfigError] = useState<string | null>(null);
  const [outboxError, setOutboxError] = useState<string | null>(null);
  const configLoadGeneration = useRef(0);
  const outboxLoadGeneration = useRef(0);

  const loadConfig = useCallback(async () => {
    const generation = ++configLoadGeneration.current;
    setConfigLoadState("loading");
    setConfigError(null);
    try {
      const loadedConfig = await portalApi.notificationConfig();
      if (generation !== configLoadGeneration.current) return;
      setConfig(loadedConfig);
      setConfigLoadState("ready");
    } catch (cause) {
      if (generation !== configLoadGeneration.current) return;
      setConfig(null);
      setConfigLoadState("error");
      setConfigError(cause instanceof Error ? cause.message : "Notification settings load failed");
    }
  }, []);

  const loadOutbox = useCallback(async () => {
    const generation = ++outboxLoadGeneration.current;
    setOutboxLoadState("loading");
    setOutboxError(null);
    try {
      const entries = await portalApi.outbox();
      if (generation !== outboxLoadGeneration.current) return;
      setOutbox(entries);
      setOutboxLoadState("ready");
    } catch (cause) {
      if (generation !== outboxLoadGeneration.current) return;
      setOutboxLoadState("error");
      setOutboxError(cause instanceof Error ? cause.message : "Notification outbox load failed");
    }
  }, []);

  useEffect(() => {
    void Promise.resolve().then(() => {
      void loadConfig();
      void loadOutbox();
      // Whether deployment tracking is available is the catalog's to say.
      void portalApi
        .catalog()
        .then((catalog) => setTracking(catalog.find((item) => item.id === "deployment-tracking") ?? null))
        .catch(() => setTracking(null));
    });
    return () => {
      configLoadGeneration.current += 1;
      outboxLoadGeneration.current += 1;
    };
  }, [loadConfig, loadOutbox]);

  async function save(change: NotificationSettings) {
    setBusy(true);
    setConfigError(null);
    try {
      setConfig(await portalApi.saveNotificationConfig(change));
      return true;
    } catch (cause) {
      setConfigError(cause instanceof Error ? cause.message : "Notification update failed");
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function toggleChannel(channel: Channel) {
    if (!config) return;
    const nextChannels = config.channels.includes(channel)
      ? config.channels.filter((candidate) => candidate !== channel)
      : [...config.channels, channel];
    await save({ channels: nextChannels });
  }

  async function saveDestinations() {
    const change: NotificationSettings = {};
    if (teamsUrl.trim()) change.teams_webhook_url = teamsUrl.trim();
    if (webhookUrl.trim()) change.webhook_url = webhookUrl.trim();
    if (await save(change)) {
      setTeamsUrl("");
      setWebhookUrl("");
    }
  }

  const scenarios = [...new Set(outbox.map((entry) => scenarioOf(entry)))];
  const shownOutbox = sourceFilter === "all" || !scenarios.includes(sourceFilter)
    ? outbox
    : outbox.filter((entry) => scenarioOf(entry) === sourceFilter);
  const pageCount = Math.max(1, Math.ceil(shownOutbox.length / PAGE_SIZE));
  const currentPage = Math.min(page, pageCount - 1);
  const pageEntries = useMemo(
    () => shownOutbox.slice(currentPage * PAGE_SIZE, (currentPage + 1) * PAGE_SIZE),
    [currentPage, shownOutbox],
  );
  const first = shownOutbox.length ? currentPage * PAGE_SIZE + 1 : 0;
  const last = Math.min((currentPage + 1) * PAGE_SIZE, shownOutbox.length);
  const channels = config ? (Object.keys(config.availability) as Channel[]) : [];
  const delivering = config ? config.channels.filter((channel) => told(config.availability[channel].last)) : [];

  return (
    <section className="view-shell" aria-labelledby="monitor-title">
      <ViewHeader
        eyebrow="Notifications"
        title="Where do msx notifications go?"
        titleId="monitor-title"
        description="Choose where msx sends notifications, and see what it sent, where, and what answered."
      />

      <div className="stack">
        {tracking && tracking.status !== "live" ? (
          <MessageBar variant="info" title={`${tracking.name}: ${sentenceCase(tracking.status)}.`}>
            {tracking.summary} It reads {tracking.surfaces.join(", ")}.
          </MessageBar>
        ) : null}

        <Card
          title="Notification channels"
          actions={config ? (
            <Badge variant={delivering.length ? "success" : "warning"}>
              {delivering.length ? `${delivering.length.toString()} delivering` : "None delivered yet"}
            </Badge>
          ) : undefined}
        >
          {configLoadState === "loading" ? <LoadingState title="Loading notification settings…">Reading where notifications go.</LoadingState> : null}
          {configError ? (
            <MessageBar
              variant="error"
              title={configLoadState === "error" ? "Notification settings unavailable." : "Notification settings update failed."}
              action={<Button variant="outline" onClick={() => void loadConfig()}>Retry notification settings</Button>}
            >
              {configError}
            </MessageBar>
          ) : null}
          {configLoadState === "ready" && config ? (
            <div className="panel stack compact" aria-busy={busy}>
              <div className="channel-list">
                {channels.map((channel) => {
                  const availability = config.availability[channel];
                  const where = destination(config, channel);
                  const badge = channelBadge(availability);
                  const last = availability.last;
                  return (
                    <div className="object-row" key={channel}>
                      <label className="checkbox-row">
                        <input type="checkbox" checked={config.channels.includes(channel)} disabled={busy || !isAdmin} onChange={() => void toggleChannel(channel)} />
                        {sentenceCase(channel)}
                      </label>
                      <div className="object-row-main">
                        <span>{where ? <>Goes to <code>{where}</code></> : "No destination set"}</span>
                        {availability.reason ? <span className="hint">{availability.reason}</span> : null}
                        {last ? (
                          <span className="hint">
                            Latest: <time dateTime={last.at}>{new Date(last.at).toLocaleString()}</time>{last.result ? ` · ${last.result}` : ""}
                            {last.next_attempt_at ? <> · next try <time dateTime={last.next_attempt_at}>{new Date(last.next_attempt_at).toLocaleString()}</time></> : null}
                          </span>
                        ) : null}
                      </div>
                      <Badge variant={badge.variant}>{badge.label}</Badge>
                    </div>
                  );
                })}
              </div>
              {isAdmin ? (
                <div className="form-grid">
                  <Field label="Teams Workflows webhook URL" hint="A channel's “Send webhook alerts to a channel” workflow URL. msx shows only its host afterwards.">
                    <input type="url" value={teamsUrl} placeholder={config.teams_webhook_host ? `Saved: ${config.teams_webhook_host}` : "https://…"} onChange={(event) => setTeamsUrl(event.target.value)} />
                  </Field>
                  <Field label="Webhook URL" hint="msx POSTs its JSON event here. msx shows only its host afterwards.">
                    <input type="url" value={webhookUrl} placeholder={config.webhook_host ? `Saved: ${config.webhook_host}` : "https://…"} onChange={(event) => setWebhookUrl(event.target.value)} />
                  </Field>
                  <div className="card-actions">
                    <Button busy={busy} disabled={busy || (!teamsUrl.trim() && !webhookUrl.trim())} onClick={() => void saveDestinations()}>Save destinations</Button>
                  </div>
                </div>
              ) : null}
            </div>
          ) : null}
        </Card>

        <Card title="Notification outbox" actions={outboxLoadState === "ready" ? <Badge variant="neutral">{shownOutbox.length} total</Badge> : undefined}>
          {outboxLoadState === "loading" ? <LoadingState title="Loading notification outbox…">Reading what msx sent and what answered.</LoadingState> : null}
          {outboxLoadState === "error" ? (
            <MessageBar variant="error" title="Notification outbox unavailable." action={<Button variant="outline" onClick={() => void loadOutbox()}>Retry outbox</Button>}>
              {outboxError}
            </MessageBar>
          ) : null}
          {outboxLoadState === "ready" ? (
            <div className="panel stack compact">
              {scenarios.length > 1 ? (
                <Field label="Source">
                  <select value={scenarios.includes(sourceFilter) ? sourceFilter : "all"} onChange={(event) => { setSourceFilter(event.target.value); setPage(0); }}>
                    <option value="all">All sources ({outbox.length})</option>
                    {scenarios.map((scenario) => <option key={scenario} value={scenario}>{sentenceCase(scenario)} ({outbox.filter((entry) => scenarioOf(entry) === scenario).length})</option>)}
                  </select>
                </Field>
              ) : null}
              {shownOutbox.length ? (
                <>
                  <div className="object-list">
                    {pageEntries.map((entry) => {
                      const delivery = deliveryPresentation[entry.status];
                      return (
                        <div className="object-row outbox-row" key={entry.dedup_key ?? `${entry.at}-${entry.channel}-${entry.event}`}>
                          <Badge variant="info">{sentenceCase(entry.channel)}</Badge>
                          <div className="object-row-main">
                            <strong>{entry.event}</strong>
                            <span>{sentenceCase(scenarioOf(entry))} · <time dateTime={entry.at}>{new Date(entry.at).toLocaleString()}</time>{entry.target ? <> · to <code>{entry.target}</code></> : null}</span>
                            {entry.result ? <span className="hint">{entry.result}</span> : null}
                          </div>
                          <Badge variant={delivery.variant}>{delivery.label}</Badge>
                        </div>
                      );
                    })}
                  </div>
                  <nav className="pagination" aria-label="Outbox pages">
                    <span>{first}–{last} of {shownOutbox.length}</span>
                    <Button variant="outline" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>Previous page</Button>
                    <Button variant="outline" disabled={currentPage >= pageCount - 1} onClick={() => setPage(currentPage + 1)}>Next page</Button>
                  </nav>
                </>
              ) : <p className="muted">Nothing has been sent yet. Scenario runs send their notifications to the channels above.</p>}
            </div>
          ) : null}
        </Card>
      </div>
    </section>
  );
}
