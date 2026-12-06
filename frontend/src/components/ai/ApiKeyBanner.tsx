import React, { useState } from 'react';
import { KeyRound, ShieldCheck, Trash2 } from 'lucide-react';
import { useClearAICredentials, useSetAICredentials } from '../../hooks/useAiApi';
import type { AIStatusResponse } from '../../types/ai';
import { Badge, Button, NoticeBanner } from '../ui/Primitives';

interface ApiKeyBannerProps {
  aiStatus: AIStatusResponse | undefined;
  compact?: boolean;
}

export const ApiKeyBanner: React.FC<ApiKeyBannerProps> = ({ aiStatus, compact = false }) => {
  const setMutation = useSetAICredentials();
  const clearMutation = useClearAICredentials();

  const [apiKeyInput, setApiKeyInput] = useState('');
  const [showEditor, setShowEditor] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  if (!aiStatus) return null;

  const canConfigureInUi = aiStatus.allow_runtime_ui_api_key !== false;
  const isConfigured = aiStatus.provider_configured;
  const keySource = aiStatus.key_source ?? (isConfigured ? 'env_secret' : 'none');
  const shouldShowForm = canConfigureInUi && (!isConfigured || showEditor);

  const handleApply = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = apiKeyInput.trim();
    if (trimmed.length < 8) return;
    setFeedback(null);
    setMutation.mutate(trimmed, {
      onSuccess: (res) => {
        // Clear immediately from component memory so the key never lingers in DOM state.
        setApiKeyInput('');
        setShowEditor(false);
        setFeedback(res.notice);
      },
    });
  };

  const handleClear = () => {
    setFeedback(null);
    clearMutation.mutate(undefined, {
      onSuccess: (res) => {
        setApiKeyInput('');
        setFeedback(res.notice);
      },
    });
  };

  return (
    <div className="rounded-md border border-border bg-surface-subtle/40 p-3 space-y-2.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 font-semibold text-fg">
          {isConfigured ? (
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
          ) : (
            <KeyRound className="h-3.5 w-3.5 text-amber-500" />
          )}
          <span>LLM Provider Connection</span>
          <span className="font-mono text-[11px] font-normal text-fg-muted">
            ({aiStatus.provider} / {aiStatus.model})
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone={aiStatus.operational ? 'emerald' : isConfigured ? 'sky' : 'amber'}>
            {aiStatus.operational
              ? keySource === 'runtime_ui'
                ? 'Ready (UI Memory Key)'
                : 'Ready (Cluster Secret)'
              : isConfigured
                ? 'Configured (Degraded)'
                : 'API Key Not Configured'}
          </Badge>

          {canConfigureInUi && isConfigured && (
            <Button variant="ghost" onClick={() => setShowEditor((v) => !v)}>
              {showEditor ? 'Cancel' : 'Change Key'}
            </Button>
          )}
          {canConfigureInUi && keySource === 'runtime_ui' && (
            <Button variant="ghost" disabled={clearMutation.isPending} onClick={handleClear}>
              <Trash2 className="h-3 w-3" />
              Clear Key
            </Button>
          )}
        </div>
      </div>

      {!compact && (
        <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] text-fg-muted">
          <span>Endpoint: <span className="text-fg">{aiStatus.base_url}</span></span>
          <span>Prompt: <span className="text-fg">{aiStatus.prompt_version}</span></span>
          <span>store=false: <span className="text-fg">{aiStatus.store_responses_disabled ? 'Enabled' : 'No'}</span></span>
        </div>
      )}

      {shouldShowForm && (
        <form onSubmit={handleApply} className="space-y-2 pt-1">
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="password"
              autoComplete="off"
              spellCheck={false}
              aria-label="LLM provider API key"
              value={apiKeyInput}
              onChange={(e) => setApiKeyInput(e.target.value)}
              placeholder="Paste your OPENAI_API_KEY (held in Hardening Engine RAM only)…"
              className="h-8 min-w-[220px] flex-1 rounded border border-border bg-surface px-2.5 font-mono text-xs text-fg placeholder:text-fg-muted"
            />
            <Button
              type="submit"
              variant="primary"
              disabled={apiKeyInput.trim().length < 8 || setMutation.isPending}
            >
              <KeyRound className="h-3.5 w-3.5" />
              {setMutation.isPending ? 'Connecting…' : 'Connect Key'}
            </Button>
          </div>
          <p className="text-[11px] text-fg-muted">
            <strong>Local dev/demo only:</strong> The key is stored strictly in the Hardening Engine&apos;s process memory
            (never saved to browser <code className="font-mono">localStorage</code>, PostgreSQL, disk, or logs) and clears automatically on pod restart.
          </p>
        </form>
      )}

      {!canConfigureInUi && !isConfigured && (
        <NoticeBanner tone="warning" title="LLM Credentials Required">
          {aiStatus.message}
        </NoticeBanner>
      )}

      {setMutation.isError && (
        <NoticeBanner tone="error">{(setMutation.error as Error).message}</NoticeBanner>
      )}
      {clearMutation.isError && (
        <NoticeBanner tone="error">{(clearMutation.error as Error).message}</NoticeBanner>
      )}
      {feedback && !setMutation.isError && !clearMutation.isError && (
        <div className="text-[11px] text-emerald-500">{feedback}</div>
      )}
    </div>
  );
};
