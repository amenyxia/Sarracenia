import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { ApiClient } from '../api';
import { ConfirmFn } from '../components/ConfirmDialog';
import { RefreshIcon } from '../components/Icons';
import { MarkovModel, ToastKind, TrainingStatus } from '../types';
import { triggerDownload } from '../utils';

interface MarkovPageProps {
  api: ApiClient;
  canWrite: boolean;
  confirm: ConfirmFn;
  notify: (text: string, kind?: ToastKind) => void;
}

const CREATE_OPTION = '__new__';

export function MarkovPage({ api, canWrite, confirm, notify }: MarkovPageProps) {
  const [models, setModels] = useState<MarkovModel[]>([]);
  const [selected, setSelected] = useState('');
  const [loading, setLoading] = useState(false);
  const [training, setTraining] = useState<TrainingStatus>({ is_training: false, model_name: '' });

  // Create form
  const [newName, setNewName] = useState('');
  const [newOrder, setNewOrder] = useState(2);

  // Train / Prune / Import / Vocab prune
  const [pruneMinFreq, setPruneMinFreq] = useState(1);
  const [vocabMinFreq, setVocabMinFreq] = useState(2);
  const trainFileRef = useRef<HTMLInputElement>(null);
  const importFileRef = useRef<HTMLInputElement>(null);

  // Generate form
  const [startText, setStartText] = useState('');
  const [maxLength, setMaxLength] = useState(50);
  const [temperature, setTemperature] = useState(0.8);
  const [topK, setTopK] = useState(0);
  const [generated, setGenerated] = useState('');
  const [generating, setGenerating] = useState(false);

  const pollTimerRef = useRef<number | null>(null);

  const stopPolling = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  const checkTrainingStatus = useCallback(async () => {
    try {
      const status = await api.getTrainingStatus();
      setTraining(status);
      if (!status.is_training) {
        stopPolling();
      }
    } catch {
      setTraining({ is_training: false, model_name: '' });
      stopPolling();
    }
  }, [api, stopPolling]);

  const startPolling = useCallback(() => {
    void checkTrainingStatus();
    if (pollTimerRef.current === null) {
      pollTimerRef.current = window.setInterval(() => {
        void checkTrainingStatus();
      }, 5000);
    }
  }, [checkTrainingStatus]);

  useEffect(() => {
    return () => stopPolling();
  }, [stopPolling]);

  const loadModels = useCallback(async () => {
    setLoading(true);
    try {
      const list = await api.getModels();
      setModels(list);
      startPolling();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to load models', 'error');
    } finally {
      setLoading(false);
    }
  }, [api, notify, startPolling]);

  useEffect(() => {
    void loadModels();
  }, [loadModels]);

  const handleCreate = async (e: Event) => {
    e.preventDefault();
    if (!newName.trim()) return;
    try {
      const created = await api.createModel(newName.trim(), newOrder);
      notify(`Model "${created.Name}" created`);
      setNewName('');
      await loadModels();
      setSelected(created.Name);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to create model', 'error');
    }
  };

  const handleTrain = async (e: Event) => {
    e.preventDefault();
    const file = trainFileRef.current?.files?.[0];
    if (!file || !selected || selected === CREATE_OPTION) {
      notify('Select a .txt corpus file first', 'error');
      return;
    }
    try {
      await api.trainModel(selected, file);
      if (trainFileRef.current) trainFileRef.current.value = '';
      notify(`Training started for "${selected}"`);
      startPolling();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to start training', 'error');
    }
  };

  const handlePruneModel = async (e: Event) => {
    e.preventDefault();
    if (!selected || selected === CREATE_OPTION) return;
    try {
      await api.pruneModel(selected, pruneMinFreq);
      notify(`Pruned "${selected}"`);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to prune model', 'error');
    }
  };

  const handleExport = async () => {
    if (!selected || selected === CREATE_OPTION) return;
    try {
      const blob = await api.exportModel(selected);
      triggerDownload(blob, `${selected}.json`);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to export model', 'error');
    }
  };

  const handleDelete = async () => {
    if (!selected || selected === CREATE_OPTION) return;
    const ok = await confirm({
      title: 'Delete model',
      message: `Permanently delete Markov model "${selected}" and its trained transitions?`,
      confirmLabel: 'Delete model',
      tone: 'danger',
    });
    if (!ok) return;
    try {
      await api.deleteModel(selected);
      notify(`Deleted "${selected}"`);
      setSelected('');
      await loadModels();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to delete model', 'error');
    }
  };

  const handleGenerate = async (e: Event) => {
    e.preventDefault();
    if (!selected || selected === CREATE_OPTION) return;
    setGenerating(true);
    try {
      const res = await api.generateText(selected, {
        maxLength,
        temperature,
        topK,
        startText: startText.trim(),
      });
      setGenerated(res.text);
    } catch (err) {
      setGenerated(`Error: ${err instanceof Error ? err.message : 'Generation failed'}`);
    } finally {
      setGenerating(false);
    }
  };

  const handleImport = async (e: Event) => {
    e.preventDefault();
    const file = importFileRef.current?.files?.[0];
    if (!file) {
      notify('Select a .json model file first', 'error');
      return;
    }
    try {
      await api.importModel(file);
      if (importFileRef.current) importFileRef.current.value = '';
      notify('Model imported');
      await loadModels();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to import model', 'error');
    }
  };

  const handleVocabPrune = async (e: Event) => {
    e.preventDefault();
    try {
      await api.pruneVocabulary(vocabMinFreq);
      notify('Global vocabulary pruned');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to prune vocabulary', 'error');
    }
  };

  const isCreating = selected === CREATE_OPTION;
  const isEditing = selected !== '' && !isCreating;

  return (
    <div class="page-stack">
      <div class="two-col-grid">
        <section class="panel">
          <div class="panel-header">
            <div class="table-title-group">
              <h2>Models</h2>
              {training.is_training && (
                <span class="status-pill status-pill-warn">Training {training.model_name}...</span>
              )}
            </div>
            <button
              type="button"
              class="btn btn-secondary btn-icon-only"
              onClick={loadModels}
              disabled={loading}
              title="Refresh models"
              aria-label="Refresh models"
            >
              <RefreshIcon />
            </button>
          </div>

          <div class="panel-body stack-md">
            <div class="field">
              <label for="model-select">Selected model</label>
              <select
                id="model-select"
                value={selected}
                onChange={(e) => setSelected((e.currentTarget as HTMLSelectElement).value)}
              >
                <option value="">Select a model...</option>
                {canWrite && <option value={CREATE_OPTION}>+ Create new model</option>}
                {models.map((m) => (
                  <option key={m.Name} value={m.Name}>
                    {m.Name} (order {m.Order})
                  </option>
                ))}
              </select>
            </div>

            {isCreating && canWrite && (
              <form class="stack-md" onSubmit={handleCreate}>
                <div class="field">
                  <label for="create-model-name">Model name</label>
                  <input
                    id="create-model-name"
                    type="text"
                    placeholder="e.g., tech-docs"
                    value={newName}
                    onInput={(e) => setNewName((e.currentTarget as HTMLInputElement).value)}
                    required
                  />
                </div>
                <div class="field">
                  <label for="create-model-order">Order</label>
                  <input
                    id="create-model-order"
                    type="number"
                    min={1}
                    value={newOrder}
                    onInput={(e) => setNewOrder(parseInt((e.currentTarget as HTMLInputElement).value, 10) || 1)}
                    required
                  />
                </div>
                <button type="submit" class="btn btn-primary">
                  Create model
                </button>
              </form>
            )}

            {isEditing && (
              <div class="stack-md">
                {canWrite && (
                  <>
                    <form class="stack-sm" onSubmit={handleTrain}>
                      <div class="field">
                        <label for="train-corpus-file">Train with corpus (.txt)</label>
                        <input id="train-corpus-file" ref={trainFileRef} type="file" accept=".txt" required />
                      </div>
                      <button type="submit" class="btn btn-primary">
                        Train model
                      </button>
                    </form>

                    <hr class="section-divider" />

                    <form class="inline-form" onSubmit={handlePruneModel}>
                      <div class="field grow">
                        <label for="prune-min-freq">Prune below frequency</label>
                        <input
                          id="prune-min-freq"
                          type="number"
                          min={1}
                          value={pruneMinFreq}
                          onInput={(e) => setPruneMinFreq(parseInt((e.currentTarget as HTMLInputElement).value, 10) || 1)}
                          required
                        />
                      </div>
                      <button type="submit" class="btn btn-secondary align-end">
                        Prune
                      </button>
                    </form>

                    <hr class="section-divider" />
                  </>
                )}

                <div class="btn-row spread">
                  <button type="button" class="btn btn-secondary" onClick={handleExport}>
                    Export JSON
                  </button>
                  {canWrite && (
                    <button type="button" class="btn btn-danger" onClick={handleDelete}>
                      Delete model
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>
        </section>

        {canWrite && (
          <section class="panel">
            <div class="panel-header">
              <h2>Global actions</h2>
            </div>
            <div class="panel-body stack-md">
              <form class="stack-sm" onSubmit={handleImport}>
                <div class="field">
                  <label for="import-model-file">Import model (.json)</label>
                  <input id="import-model-file" ref={importFileRef} type="file" accept=".json" required />
                </div>
                <button type="submit" class="btn btn-secondary">
                  Import model
                </button>
              </form>

              <hr class="section-divider" />

              <form class="inline-form" onSubmit={handleVocabPrune}>
                <div class="field grow">
                  <label for="vocab-prune-freq">Prune global vocabulary below frequency</label>
                  <input
                    id="vocab-prune-freq"
                    type="number"
                    min={1}
                    value={vocabMinFreq}
                    onInput={(e) => setVocabMinFreq(parseInt((e.currentTarget as HTMLInputElement).value, 10) || 1)}
                    required
                  />
                </div>
                <button type="submit" class="btn btn-secondary align-end">
                  Prune vocabulary
                </button>
              </form>
            </div>
          </section>
        )}
      </div>

      {isEditing && (
        <section class="panel">
          <div class="panel-header">
            <h2>Test generation</h2>
          </div>
          <div class="panel-body stack-md">
            <form class="stack-md" onSubmit={handleGenerate}>
              <div class="field">
                <label for="gen-start">Starting text (optional)</label>
                <input
                  id="gen-start"
                  type="text"
                  placeholder="e.g., once upon a time"
                  value={startText}
                  onInput={(e) => setStartText((e.currentTarget as HTMLInputElement).value)}
                />
              </div>

              <div class="three-col-grid">
                <div class="field">
                  <label for="gen-length">Max length</label>
                  <input
                    id="gen-length"
                    type="number"
                    min={1}
                    max={500}
                    value={maxLength}
                    onInput={(e) => setMaxLength(parseInt((e.currentTarget as HTMLInputElement).value, 10) || 50)}
                  />
                </div>
                <div class="field">
                  <label for="gen-temp">Temperature</label>
                  <input
                    id="gen-temp"
                    type="number"
                    min={0}
                    max={2}
                    step={0.1}
                    value={temperature}
                    onInput={(e) => setTemperature(parseFloat((e.currentTarget as HTMLInputElement).value) || 0)}
                  />
                </div>
                <div class="field">
                  <label for="gen-topk">Top-K</label>
                  <input
                    id="gen-topk"
                    type="number"
                    min={0}
                    max={100}
                    value={topK}
                    onInput={(e) => setTopK(parseInt((e.currentTarget as HTMLInputElement).value, 10) || 0)}
                  />
                </div>
              </div>

              <div>
                <button type="submit" class="btn btn-primary" disabled={generating}>
                  {generating ? 'Generating...' : 'Generate sample'}
                </button>
              </div>
            </form>

            <div class="field">
              <label for="gen-output">Output</label>
              <textarea
                id="gen-output"
                class="code-area"
                rows={6}
                readOnly
                value={generated}
                placeholder="Generated text appears here."
              />
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
