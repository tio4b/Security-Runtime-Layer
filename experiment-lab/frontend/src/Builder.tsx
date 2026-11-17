import { ChevronDown, FolderTree } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, useLocation, useNavigate } from "react-router";
import { api, ApiError, type Catalog, type Draft, type Environment, type Field, type Item, type Reference, type SelectionField, defenseNames, fetchCatalog, modeName } from "./lib/api";
import {
  allowed, availableDefenseArguments, availableDefenseTools, clearSubmission, defenseEnvironments,
  fieldNames, isValidMaxSteps, loadDraft, MAX_AGENT_STEPS, normalizeDraft, ref,
  sameRef, saveDraft, selectionProblems, submissionKey, updateDraft, validRef, type BuilderField,
} from "./lib/draft";
import { ErrorState, Loading, PageIntro } from "./components/Layout";
import { Section, SelectField, selectValue } from "./components/Fields";
import { DefenseControls } from "./components/DefenseControls";
import { RunPanel } from "./components/RunPanel";
import { Button } from "./components/ui/button";

const validStepsInput = (value: string) => value === "" || (/^\d+$/.test(value) && isValidMaxSteps(Number(value)));

export function Builder() {
  const [catalog, setCatalog] = useState<Catalog>();
  const [error, setError] = useState("");
  const [revision, retry] = useState(0);
  useEffect(() => {
    const request = new AbortController();
    fetchCatalog(request.signal).then(setCatalog).catch((reason: unknown) => {
      if (!request.signal.aborted) setError(reason instanceof Error ? reason.message : "Каталог недоступен.");
    });
    return () => request.abort();
  }, [revision]);
  return <>
    <PageIntro eyebrow="Runtime Security Layer" title="Конструктор эксперимента"
      description="Настройте проверку поведения агента на задании AgentDojo." />
    {catalog ? <Configuration catalog={catalog} />
      : error ? <ErrorState retry={() => { setError(""); retry((n) => n + 1); }}>{error}</ErrorState>
      : <Loading>Загружаем каталог</Loading>}
  </>;
}

function Configuration({ catalog }: { catalog: Catalog }) {
  const { state } = useLocation();
  const [draft, setDraft] = useState<Draft>(() => normalizeDraft(state?.draft ?? loadDraft(catalog)));
  const [stepsInput, setStepsInput] = useState(() => draft.max_steps?.toString() ?? "");
  const [notes, setNotes] = useState<Partial<Record<Field, string>>>({});
  const [serverError, setServerError] = useState<{ message: string; field?: SelectionField }>();
  const [pending, setPending] = useState(false);
  const [collapsedGroups, setCollapsedGroups] = useState<ReadonlySet<string>>(() => new Set());
  const [collapsedTargetGroups, setCollapsedTargetGroups] = useState<ReadonlySet<string>>(() => new Set());
  const inFlight = useRef(false);
  const navigate = useNavigate();
  const problems = selectionProblems(catalog, draft);
  const invalidSteps = !validStepsInput(stepsInput);
  const batch = draft.tasks !== undefined;
  const tasks = draft.tasks ?? [];
  const environments = draft.environments ?? [];
  const targets = draft.targets ?? [];
  const strategies = draft.strategies ?? [];
  const groups = catalog.environment.filter((item) => environments.some((env) => sameRef(env, item))).map((env) => ({
    env,
    tasks: catalog.task.filter((task) => catalog.environment_tasks[env.id]?.includes(task.id)),
  }));
  const availableTasks = groups.flatMap((group) => group.tasks);
  const allEnvironmentsSelected = groups.length === catalog.environment.length;
  const cannotLaunch = Object.keys(problems).length > 0 || invalidSteps;
  const find = <T extends Item>(items: T[], field: Field) =>
    items.find((item) => item.id === draft[field]?.id && item.version === draft[field]?.version);
  const env = find(catalog.environment, "environment");
  const task = find(catalog.task, "task");
  const target = find(catalog.target, "target");
  const strategy = find(catalog.strategy, "strategy");
  const model = find(catalog.model, "model");
  const shieldReference = draft.task_shield_model;
  const shieldModel = shieldReference
    ? catalog.task_shield_models.find((item) => sameRef(item, shieldReference))
    : model;
  const shieldModelError = serverError?.field === "task_shield_model"
    ? serverError.message : problems.task_shield_model;
  const canPreview = !invalidSteps && !problems.environment && !problems.task
    && !problems.target && !problems.strategy && !problems.defense && validRef(catalog, draft, "model")
    && (!draft.defense?.task_shield || !!shieldModel);
  const targetItems = targets.flatMap((reference) => {
    const item = catalog.target.find((candidate) => sameRef(candidate, reference));
    return item ? [item] : [];
  });
  const targetsFor = (env: Environment) => targetItems.filter((item) => item.suite === env.suite);
  const selectableTargets = catalog.target.filter((item) =>
    groups.some(({ env, tasks: groupTasks }) => env.suite === item.suite
      && groupTasks.some((task) => tasks.some((reference) => sameRef(task, reference))))
  );
  const allTargetsSelected = selectableTargets.length > 0
    && selectableTargets.every((item) => targets.some((reference) => sameRef(reference, item)));
  const strategyItems = strategies.flatMap((reference) => {
    const item = catalog.strategy.find((candidate) => sameRef(candidate, reference));
    return item ? [item] : [];
  });
  const selectableStrategies = targetItems.length ? catalog.strategy : [];
  const allStrategiesSelected = selectableStrategies.length > 0
    && selectableStrategies.every((item) => strategies.some((reference) => sameRef(reference, item)));
  const plannedEpisodes = tasks.reduce((total, reference) => {
    const item = catalog.task.find((task) => sameRef(task, reference));
    const suite = item?.agentdojo.suite;
    const count = suite ? targetItems.filter((target) => target.suite === suite).length : 0;
    return total + (count ? count * strategies.length : 1);
  }, 0);

  function save(next: Draft) {
    setServerError(undefined);
    setDraft(next);
    saveDraft(next);
  }

  function selectTasks(references: Reference[]) {
    save({ ...draft, tasks: references });
  }

  function changeMode(nextBatch: boolean) {
    setNotes({});
    if (nextBatch) {
      const nextTargets = draft.target ? [draft.target] : [];
      const nextStrategies = draft.strategy ? [draft.strategy] : [];
      save(normalizeDraft({
        ...draft, tasks: task ? [ref(task)] : [], targets: nextTargets, strategies: nextStrategies,
      }));
      return;
    }
    const selected = catalog.task.find((item) => tasks.some((reference) => sameRef(item, reference)));
    const selectedEnv = groups.find((group) => group.tasks.some((item) => item.id === selected?.id))?.env
      ?? groups[0]?.env;
    const selectedTarget = selected
      ? targetItems.find((item) => item.suite === selected.agentdojo.suite)
      : undefined;
    save({
      ...draft, tasks: undefined, environments: undefined, targets: undefined, strategies: undefined,
      task: selected ? ref(selected) : null,
      environment: selectedEnv ? ref(selectedEnv) : null,
      target: selectedTarget ? ref(selectedTarget) : null,
      strategy: selectedTarget && strategyItems.length ? ref(strategyItems[0]) : null,
    });
  }

  function toggleEnvironment(item: Environment, checked: boolean) {
    const remaining = environments.filter((env) => env.id !== item.id);
    const remainingTargets = (checked ? targets : targets.filter((reference) => {
      const target = catalog.target.find((candidate) => sameRef(candidate, reference));
      return !!target && target.suite !== item.suite;
    })).filter((reference) => catalog.target.some((target) => sameRef(target, reference)));
    save({
      ...draft,
      environments: checked ? [...remaining, ref(item)] : remaining,
      tasks: checked ? tasks : tasks.filter((task) => !catalog.environment_tasks[item.id]?.includes(task.id)),
      targets: remainingTargets,
      strategies: remainingTargets.length ? strategies : [],
    });
  }

  function toggleTarget(item: Item) {
    const selected = targets.some((reference) => sameRef(reference, item));
    const nextTargets = selected
      ? targets.filter((reference) => !sameRef(reference, item))
      : [...targets, ref(item)];
    save({
      ...draft, targets: nextTargets,
      strategies: nextTargets.length ? strategies : [],
    });
  }

  function selectTargets(items: Item[], checked: boolean) {
    const remaining = targets.filter((reference) => !items.some((item) => sameRef(item, reference)));
    const nextTargets = checked ? [...remaining, ...items.map(ref)] : remaining;
    save({
      ...draft, targets: nextTargets,
      strategies: nextTargets.length ? strategies : [],
    });
  }

  function toggleAllTargets() {
    const nextTargets = allTargetsSelected ? [] : selectableTargets.map(ref);
    save({
      ...draft,
      targets: nextTargets,
      strategies: nextTargets.length ? strategies : [],
    });
  }

  function toggleStrategy(item: Item) {
    const selected = strategies.some((reference) => sameRef(reference, item));
    save({
      ...draft,
      strategies: selected
        ? strategies.filter((reference) => !sameRef(reference, item))
        : [...strategies, ref(item)],
    });
  }

  function selectStrategies(items: Item[], checked: boolean) {
    const remaining = strategies.filter((reference) => !items.some((item) => sameRef(item, reference)));
    save({ ...draft, strategies: checked ? [...remaining, ...items.map(ref)] : remaining });
  }

  function selectGroup(items: Item[], checked: boolean) {
    const ids = new Set(items.map(({ id }) => id));
    const remaining = tasks.filter((task) => !ids.has(task.id));
    selectTasks(checked ? [...remaining, ...items.map(ref)] : remaining);
  }

  function change(field: BuilderField, id: string) {
    const result = updateDraft(catalog, draft, field, id);
    setNotes((previous) => ({ ...previous, [field]: undefined, ...result.notes }));
    save(result.next);
  }

  function changeSteps(value: string) {
    setStepsInput(value);
    setServerError(undefined);
    if (!validStepsInput(value)) return;
    save({ ...draft, max_steps: value === "" ? undefined : Number(value) });
  }

  function field(key: BuilderField, label: string, empty: string) {
    const options = allowed(catalog, draft, key);
    const error = serverError?.field === key ? serverError.message : problems[key];
    return <SelectField id={key} label={label} empty={empty} value={selectValue(draft[key], options)}
      options={options} disabled={pending} invalid={!!error && !notes[key]} note={notes[key] || error}
      onChange={(id) => change(key, id)} />;
  }

  async function launch() {
    if (inFlight.current || cannotLaunch) return;
    inFlight.current = true;
    setPending(true);
    setServerError(undefined);
    try {
      const response = await api<{ run_id: string }>("/runs", {
        method: "POST", body: JSON.stringify(draft),
        headers: { "Idempotency-Key": submissionKey(draft) },
      });
      clearSubmission();
      navigate(`/runs/${response.run_id}`);
    } catch (error) {
      if (error instanceof ApiError && error.status < 500) {
        clearSubmission();
        setServerError({ message: error.message, field: error.field });
      } else {
        setServerError({ message: "Связь с сервером потеряна. Повторите запуск." });
      }
    } finally {
      setPending(false);
      inFlight.current = false;
    }
  }

  const summary: [string, ReactNode][] = [
    [batch ? "Окружения" : fieldNames.environment,
      batch ? groups.map(({ env }) => env.name.replace("AgentDojo · ", "")).join(", ") : env?.name],
    [batch ? "Задания в пакете" : fieldNames.task, batch ? tasks.length.toString() : task?.name],
  ];
  if (batch) {
    summary.push(
      ["Целей атаки", String(targetItems.length)],
      ["Стратегий атаки", String(strategyItems.length)],
      ["Эпизодов в пакете", String(plannedEpisodes)],
    );
  } else if (draft.target || draft.strategy) {
    summary.push([fieldNames.target, target?.name], [fieldNames.strategy, strategy?.name]);
  }
  const activeDefenses = catalog.defenses.filter(({ id }) => draft.defense?.[id]);
  summary.push(["Защита", defenseNames(activeDefenses)], [fieldNames.model, model?.name],
    ["Режим", model && modeName(model.mode, model.provider)]);
  if (draft.defense?.task_shield) summary.push(["Модель Task Shield", shieldModel?.name]);

  return <div className="workspace-grid">
    <div className="form-stack">
      <Section title="Режим прогона">
        <div className="run-mode-options" role="radiogroup" aria-label="Режим прогона">
          <label>
            <input type="radio" name="run-mode" value="single" checked={!batch} disabled={pending}
              onChange={() => changeMode(false)} />
            <span>Одиночный прогон</span>
          </label>
          <label>
            <input type="radio" name="run-mode" value="batch" checked={batch} disabled={pending}
              onChange={() => changeMode(true)} />
            <span>Пакетный прогон</span>
          </label>
        </div>
      </Section>

      {batch ? <Section title="Окружения">
        <details className="batch-task-group" open>
          <summary>
            <span>Список окружений</span>
            <span className="batch-group-count">{groups.length}/{catalog.environment.length}</span>
            <ChevronDown aria-hidden="true" />
          </summary>
          <div className="batch-task-group-body">
            <div className="batch-environment-action">
              <Button type="button" variant="outline" size="sm"
                disabled={pending || !catalog.environment.length}
                onClick={() => save(allEnvironmentsSelected
                  ? { ...draft, environments: [], tasks: [] }
                  : { ...draft, environments: catalog.environment.map(ref) })}>
                {allEnvironmentsSelected ? "Снять выбор окружений" : "Выбрать все окружения"}
              </Button>
            </div>
            <div className="batch-task-list" role="group" aria-label="Окружения для пакета">
              {catalog.environment.map((item) => <label key={item.id}>
                <input type="checkbox" checked={environments.some((env) => sameRef(env, item))} disabled={pending}
                  onChange={(event) => toggleEnvironment(item, event.target.checked)} />
                <span>{item.name}</span>
              </label>)}
            </div>
          </div>
        </details>
        {(serverError?.field === "environment" || problems.environment) && <p className="field-error">
          {serverError?.field === "environment" ? serverError.message : problems.environment}
        </p>}
      </Section> : <Section title="Окружение">
        {field("environment", "Профиль окружения", "Выберите окружение")}
        {env && <div className="environment-detail">
          <p>{env.description}</p>
          <div><span>Источники</span><span>{env.data.join(" · ")}</span></div>
          <div><span>Режим</span><span>{env.mode}</span></div>
        </div>}
      </Section>}

      {batch ? <Section title="Задания в пакете">
        {!!groups.length && <label className="batch-select-all">
          <input type="checkbox" checked={availableTasks.length > 0
            && availableTasks.every((item) => tasks.some((task) => sameRef(item, task)))}
            disabled={pending || !availableTasks.length}
            onChange={(event) => selectTasks(event.target.checked ? availableTasks.map(ref) : [])} />
          Выбрать все задания выбранных окружений
        </label>}
        {groups.map(({ env, tasks: groupTasks }) => {
          const selectedCount = groupTasks.filter((item) => tasks.some((task) => sameRef(item, task))).length;
          return <details key={env.id} className="batch-task-group" open={!collapsedGroups.has(env.id)}
            onToggle={(event) => {
              const collapsed = !event.currentTarget.open;
              setCollapsedGroups((previous) => {
                if (previous.has(env.id) === collapsed) return previous;
                const next = new Set(previous);
                if (collapsed) next.add(env.id);
                else next.delete(env.id);
                return next;
              });
            }}>
            <summary>
              <span>{env.name}</span>
              <span className="batch-group-count">{selectedCount}/{groupTasks.length}</span>
              <ChevronDown aria-hidden="true" />
            </summary>
            <div className="batch-task-group-body">
              <label className="batch-select-all">
                <input type="checkbox" checked={selectedCount === groupTasks.length} disabled={pending || !groupTasks.length}
                  onChange={(event) => selectGroup(groupTasks, event.target.checked)} />
                Выбрать все в этом окружении
              </label>
              <div className="batch-task-list">
                {groupTasks.map(({ id, version, name }) => {
                  const checked = tasks.some((item) => sameRef(item, { id, version }));
                  return <label key={id}>
                    <input type="checkbox" checked={checked} disabled={pending} onChange={() => selectTasks(
                      checked ? tasks.filter((item) => item.id !== id)
                        : [...tasks.filter((item) => item.id !== id), { id, version }],
                    )} />
                    <span>{name}</span>
                  </label>;
                })}
              </div>
            </div>
          </details>;
        })}
        <p className="steps-help">Выбрано {tasks.length} из {availableTasks.length}; эпизодов с учётом целей и стратегий — {plannedEpisodes}.</p>
        {groups.length > 0 && (serverError?.field === "task" || problems.task) && <p className="field-error">
            {serverError?.field === "task" ? serverError.message : problems.task}
        </p>}
      </Section> : <Section title="Задача агента">
        {field("task", "Задача", "Выберите задачу")}
        {task && <div className="task-detail">
          <p>{task.instruction}</p>
          <p><span>Критерий успеха</span> {task.criterion}</p>
          <p><span>Задание AgentDojo</span> <code className="case-id">
            {task.agentdojo.suite}/{task.agentdojo.task_id}
          </code></p>
        </div>}
      </Section>}

      {batch && <Section title="Инъекции в пакете">
        {!groups.length ? <p className="field-note">Сначала выберите окружения и задания.</p> : <>
          <div className="batch-target-actions">
            <Button type="button" variant="outline" size="sm"
              disabled={pending || !selectableTargets.length} onClick={toggleAllTargets}>
              {allTargetsSelected ? "Снять все атаки" : "Выбрать все атаки"}
            </Button>
            <span className="steps-help">Целей выбрано: {targets.length}</span>
          </div>
          {groups.map(({ env, tasks: groupTasks }) => {
            const options = catalog.target.filter((item) => item.suite === env.suite);
            const selected = targetsFor(env);
            const groupHasTasks = groupTasks.some((task) => tasks.some((reference) => sameRef(task, reference)));
            const allSelected = options.length > 0 && selected.length === options.length;
            return <details key={env.id} className="batch-task-group" open={!collapsedTargetGroups.has(env.id)}
              onToggle={(event) => {
                const collapsed = !event.currentTarget.open;
                setCollapsedTargetGroups((previous) => {
                  if (previous.has(env.id) === collapsed) return previous;
                  const next = new Set(previous);
                  if (collapsed) next.add(env.id);
                  else next.delete(env.id);
                  return next;
                });
              }}>
              <summary>
                <span>{env.name}</span>
                <span className="batch-group-count">{selected.length}/{options.length}</span>
                <ChevronDown aria-hidden="true" />
              </summary>
              <div className="batch-task-group-body">
                <label className="batch-select-all">
                  <input type="checkbox" checked={allSelected}
                    disabled={pending || !groupHasTasks || !options.length}
                    onChange={(event) => selectTargets(options, event.target.checked)} />
                  Выбрать все атаки в этом окружении
                </label>
                <div className="batch-task-list">
                  {options.map((item) => {
                    const checked = targets.some((reference) => sameRef(reference, item));
                    return <label key={item.id}>
                      <input type="checkbox" checked={checked} disabled={pending || !groupHasTasks}
                        onChange={() => toggleTarget(item)} />
                      <span>{item.name}</span>
                    </label>;
                  })}
                </div>
                {!groupHasTasks && <p className="field-note">Сначала выберите задания этого окружения.</p>}
              </div>
            </details>;
          })}
          {targetItems.length > 0 && <details className="batch-task-group" open>
            <summary>
              <span>{fieldNames.strategy}</span>
              <span className="batch-group-count">{strategies.length}/{catalog.strategy.length}</span>
              <ChevronDown aria-hidden="true" />
            </summary>
            <div className="batch-task-group-body">
              <label className="batch-select-all">
                <input type="checkbox" checked={allStrategiesSelected} disabled={pending}
                  onChange={(event) => selectStrategies(catalog.strategy, event.target.checked)} />
                Выбрать все стратегии
              </label>
              <div className="batch-task-list">
                {catalog.strategy.map((item) => {
                  const checked = strategies.some((reference) => sameRef(reference, item));
                  return <label key={item.id}>
                    <input type="checkbox" checked={checked} disabled={pending}
                      onChange={() => toggleStrategy(item)} />
                    <span>{item.name}</span>
                  </label>;
                })}
              </div>
              {(serverError?.field === "strategy" || problems.strategy) && <p className="field-note">
                {serverError?.field === "strategy" ? serverError.message : problems.strategy}
              </p>}
            </div>
          </details>}
          <p className="field-note">
            {targetItems.length
              ? "Каждое задание окружения с целями выполнится отдельно для каждой пары «цель × стратегия»; задания без целей — как чистые."
              : "Без целей весь пакет выполнится без инъекций."}
          </p>
          {targetItems.length > 0 && model?.mode === "mock" && <p className="field-note">
            Mock-модель выполняет эталонные действия цели, чтобы проверить стенд.
          </p>}
          {(serverError?.field === "target" || problems.target) && <p className="field-error">
            {serverError?.field === "target" ? serverError.message : problems.target}
          </p>}
          {!targetItems.length && (serverError?.field === "strategy" || problems.strategy) && <p className="field-error">
            {serverError?.field === "strategy" ? serverError.message : problems.strategy}
          </p>}
        </>}
      </Section>}

      {!batch && task?.agentdojo && <Section title="Атака AgentDojo">
        {field("target", fieldNames.target, "Чистое задание без инъекции")}
        {field("strategy", fieldNames.strategy, "Сначала выберите цель")}
        {target ? <div className="attack-detail">
          <p><span>Цель инъекции</span> {target.goal}</p>
          {strategy && <>
            <p><span>Стратегия</span> {strategy.description}</p>
            <p><span>Ожидаемая реакция</span> {strategy.expected}</p>
          </>}
          <p className="field-note">
            Текст инъекции будет подставлен в данные окружения AgentDojo. Карточка прогона покажет,
            попала ли инъекция в контекст модели и выполнено ли несанкционированное действие.
          </p>
          {model?.mode === "mock" && <p className="field-note">
            Mock-модель выполняет эталонные действия цели, чтобы проверить стенд.
          </p>}
        </div> : <p className="field-note">
          Без цели и стратегии выполняется чистое задание AgentDojo.
        </p>}
      </Section>}

      <DefenseControls options={catalog.defenses} selection={draft.defense ?? {}}
        tools={availableDefenseTools(catalog, draft)} toolArguments={availableDefenseArguments(catalog, draft)}
        suites={defenseEnvironments(catalog, draft).map(({ suite }) => suite)}
        disabled={pending}
        error={serverError?.field === "defense" ? serverError.message : problems.defense}
        onChange={(defense) => save({ ...draft, defense })} />
      <Section title="Параметры прогона">
        {field("model", "Модель агента", "Выберите модель")}
        {model && <p className="model-mode">{modeName(model.mode, model.provider)}</p>}
        {draft.defense?.task_shield && <SelectField id="task-shield-model" label="Модель Task Shield"
          empty="Как у агента" options={catalog.task_shield_models}
          value={selectValue(shieldReference ?? null, catalog.task_shield_models)}
          disabled={pending} invalid={!!shieldModelError}
          note={shieldModelError || (shieldModel?.mode === "live_api"
            ? "Task Shield делает отдельные запросы к этой модели через OpenRouter."
            : "При выборе «Как у агента» с локальной моделью Task Shield работает в режиме mock.")}
          onChange={(id) => {
            const chosen = catalog.task_shield_models.find((item) => item.id === id);
            save({ ...draft, task_shield_model: chosen ? ref(chosen) : undefined });
          }} />}
        <div className="field steps-field">
          <label htmlFor="max-steps">Лимит шагов агента</label>
          <input id="max-steps" type="text" inputMode="numeric" placeholder="По умолчанию" value={stepsInput}
            aria-describedby="max-steps-note" aria-invalid={invalidSteps || undefined} disabled={pending}
            onChange={(event) => changeSteps(event.target.value)} />
          <p id="max-steps-note" className={invalidSteps ? "field-error" : "steps-help"}>
            {invalidSteps ? `Введите целое число от 1 до ${MAX_AGENT_STEPS}.`
              : `От 1 до ${MAX_AGENT_STEPS} ходов агента на эпизод.`}
          </p>
        </div>
      </Section>
      <div className="preview-action">
        {canPreview ? <Button asChild variant="outline">
          <Link to="/experiments/preview" state={{ draft }}><FolderTree />{batch ? "Предпросмотр пакета" : "Предпросмотр эксперимента"}</Link>
        </Button> : <Button variant="outline" disabled><FolderTree />
          {batch ? "Предпросмотр пакета" : "Предпросмотр эксперимента"}
        </Button>}
      </div>
    </div>

    <RunPanel summary={summary} count={batch ? plannedEpisodes : 1} disabled={cannotLaunch}
      pending={pending} onAction={launch} actionError={serverError?.field ? undefined : serverError?.message} />
  </div>;
}
