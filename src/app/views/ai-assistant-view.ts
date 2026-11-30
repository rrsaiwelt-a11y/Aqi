import { isPlatformBrowser } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  PLATFORM_ID,
  computed,
  effect,
  inject,
  signal,
} from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule, Validators } from '@angular/forms';
import { MatIconModule } from '@angular/material/icon';
import {
  AiMessageMode,
  AiModelOption,
  AiPersonaOption,
  buildTelemetryContextSummary,
} from '../core/ai-persistence-helpers';
import { stripMarkdownForPreview } from '../core/markdown-formatter';
import { FirebaseSocStore } from '../core/firebase-soc-store';
import { TelemetryStore } from '../core/telemetry-store';
import { AiMarkdownMessage } from './ai-markdown-message';

export interface LocalAiMessage {
  id: string;
  role: 'user' | 'assistant';
  mode: AiMessageMode;
  text: string;
  modelUsed: string;
  createdAtLabel: string;
  webSources?: { uri: string; title: string }[];
  mapPlaces?: { uri: string; title: string; snippet?: string }[];
}

interface QuickPromptPreset {
  id: string;
  label: string;
  mode: 'chat' | 'search' | 'maps';
  prompt: string;
}

@Component({
  changeDetection: ChangeDetectionStrategy.OnPush,
  selector: 'app-ai-assistant-view',
  imports: [MatIconModule, ReactiveFormsModule, AiMarkdownMessage],
  template: `
    <section
      data-testid="ai-assistant-view"
      class="flex flex-col gap-6"
      aria-label="Asystent SOC AI (Gemini) i Baza Firestore"
    >
      <!-- Header Summary Strip -->
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-5 shadow-sm flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <div class="flex flex-wrap items-center gap-2.5">
            <h1 class="text-lg font-bold text-slate-900 dark:text-slate-100">
              Asystent SOC AI — Analiza Zero Trust, Grounding i Transkrypcja
            </h1>
            <span class="px-2 py-0.5 rounded text-[11px] font-mono font-semibold bg-sky-50 dark:bg-sky-950 text-sky-800 dark:text-sky-300 border border-sky-200 dark:border-sky-800">
              Server-Side Gemini API
            </span>
          </div>
          <p class="text-xs text-slate-600 dark:text-slate-400 mt-1">
            Wieloturowy czat Zero Trust (Hydrogen / Flash Lite), weryfikacja w Google Search, kontekst przestrzenny Google Maps oraz dyktowanie notatek głosowych mikrofonem.
          </p>
        </div>

        <div class="flex flex-wrap items-center gap-2.5">
          @if (firebaseStore.isSignedIn()) {
            <div class="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-emerald-50 dark:bg-emerald-950/60 border border-emerald-200 dark:border-emerald-800 text-xs text-emerald-900 dark:text-emerald-200">
              <mat-icon class="!text-sm !w-4 !h-4 text-emerald-600 dark:text-emerald-400">verified_user</mat-icon>
              <span class="font-semibold">{{ firebaseStore.operatorName() }}</span>
              <span class="text-[10px] font-mono opacity-80">Firestore SYNC</span>
            </div>
            <button
              type="button"
              data-testid="ai-new-cloud-session-btn"
              (click)="startNewSession()"
              class="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold bg-slate-900 dark:bg-sky-600 text-white hover:bg-slate-800 dark:hover:bg-sky-500 transition-colors cursor-pointer"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">add_comment</mat-icon>
              <span>Nowa sesja w chmurze</span>
            </button>
          } @else {
            <button
              type="button"
              data-testid="ai-google-signin-btn"
              [disabled]="firebaseStore.authBusy()"
              (click)="firebaseStore.signInWithGoogle()"
              class="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-slate-900 dark:bg-sky-600 text-white hover:bg-slate-800 dark:hover:bg-sky-500 disabled:opacity-50 transition-colors cursor-pointer"
            >
              <mat-icon class="!text-sm !w-4 !h-4 leading-none">login</mat-icon>
              <span>{{ firebaseStore.authBusy() ? 'Logowanie...' : 'Zaloguj przez Google (zapis Firestore)' }}</span>
            </button>
          }
        </div>
      </div>

      @if (firebaseStore.authError(); as authErr) {
        <div class="bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800 rounded-xl px-4 py-3 text-xs text-rose-800 dark:text-rose-200 flex items-center gap-2">
          <mat-icon class="!text-base !w-4 !h-4 shrink-0">error</mat-icon>
          <span>{{ authErr }}</span>
        </div>
      }

      <!-- Two-Column Workspace: Left (Sessions + Saved SOC Cases), Right (Chat + Grounding + Voice) -->
      <div class="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <!-- Left Sidebar: Cloud Sessions & Saved SOC Cases (4 cols) -->
        <aside class="lg:col-span-4 flex flex-col gap-5">
          <!-- Model & Persona Controls Card -->
          <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-4 shadow-sm flex flex-col gap-3.5">
            <h2 class="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Konfiguracja modelu i persony SOC
            </h2>

            <div class="flex flex-col gap-1.5">
              <label for="ai-model-select" class="text-xs font-semibold text-slate-700 dark:text-slate-300">
                Model Gemini
              </label>
              <select
                id="ai-model-select"
                data-testid="ai-model-select"
                [value]="selectedModel()"
                (change)="onModelChange($event)"
                class="w-full px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-900 dark:text-slate-100"
              >
                <option value="gemini-4-hydrogen">gemini-4-hydrogen (Analiza Zero Trust & Grounding)</option>
                <option value="gemini-3.1-flash-lite">gemini-3.1-flash-lite (Szybki triaż alertów)</option>
              </select>
            </div>

            <div class="flex flex-col gap-1.5">
              <label for="ai-persona-select" class="text-xs font-semibold text-slate-700 dark:text-slate-300">
                Rola systemowa (System Instruction)
              </label>
              <select
                id="ai-persona-select"
                data-testid="ai-persona-select"
                [value]="selectedPersona()"
                (change)="onPersonaChange($event)"
                class="w-full px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-900 dark:text-slate-100"
              >
                <option value="soc_architect">Architekt Zero Trust (CRA / NIS2 / Ed25519)</option>
                <option value="incident_responder">Operator SOC (Kryminalistyka Spoofing / mTLS)</option>
                <option value="environmental_analyst">Analityk Środowiskowy (PM2.5 / GIOŚ / Wiatr)</option>
              </select>
            </div>

            @if (selectedModel() === 'gemini-4-hydrogen') {
              <div class="flex flex-col gap-1.5">
                <label for="ai-thinking-select" class="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Głębia rozumowania (ThinkingLevel)
                </label>
                <select
                  id="ai-thinking-select"
                  [value]="thinkingLevel()"
                  (change)="onThinkingChange($event)"
                  class="w-full px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-900 dark:text-slate-100"
                >
                  <option value="low">Niski (szybka odpowiedź)</option>
                  <option value="medium">Średni (zrównoważony)</option>
                  <option value="high">Wysoki (dokładny audyt)</option>
                </select>
              </div>
            }

            <label class="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer pt-1">
              <input
                type="checkbox"
                [checked]="includeTelemetryContext()"
                (change)="onTelemetryContextToggle($event)"
                class="rounded border-slate-300 dark:border-slate-600 accent-sky-600"
              />
              <span>Dołącz bieżącą telemetrię (9 stacji + anomalie)</span>
            </label>
          </div>

          <!-- Persisted AI Sessions in Firestore -->
          <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-4 shadow-sm flex flex-col gap-3">
            <div class="flex items-center justify-between">
              <h2 class="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Sesje AI (Firestore)
              </h2>
              <span class="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                {{ firebaseStore.sessions().length }}
              </span>
            </div>

            @if (!firebaseStore.isSignedIn()) {
              <p class="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                Sesja działa lokalnie w pamięci przeglądarki. Zaloguj się kontem Google, aby automatycznie synchronizować historię rozmów z bazą Firestore.
              </p>
            } @else if (firebaseStore.sessions().length === 0) {
              <p class="text-xs text-slate-500 dark:text-slate-400">
                Brak zapisanych sesji. Wyślij pierwszą wiadomość lub kliknij „Nowa sesja w chmurze”.
              </p>
            } @else {
              <div class="flex flex-col gap-2 max-h-56 overflow-y-auto pr-1">
                @for (sess of firebaseStore.sessions(); track sess.sessionId) {
                  <div
                    [class]="
                      firebaseStore.activeSessionId() === sess.sessionId
                        ? 'p-2.5 rounded-xl border border-sky-500/60 bg-sky-50/70 dark:bg-sky-950/50 flex items-start justify-between gap-2'
                        : 'p-2.5 rounded-xl border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/60 flex items-start justify-between gap-2'
                    "
                  >
                    <button
                      type="button"
                      (click)="firebaseStore.selectSession(sess.sessionId)"
                      class="text-left flex-1 min-w-0 cursor-pointer"
                    >
                      <div class="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {{ sess.title }}
                      </div>
                      <div class="text-[10px] font-mono text-slate-500 dark:text-slate-400 mt-0.5">
                        {{ sess.messageCount }} wiad. · {{ sess.status === 'archived' ? 'ARCHIWUM' : 'AKTYWNA' }}
                      </div>
                    </button>
                    @if (sess.status === 'active') {
                      <button
                        type="button"
                        (click)="firebaseStore.archiveChatSession(sess.sessionId)"
                        aria-label="Archiwizuj sesję"
                        class="text-slate-400 hover:text-amber-600 dark:hover:text-amber-400 cursor-pointer p-1"
                      >
                        <mat-icon class="!text-sm !w-4 !h-4 leading-none">archive</mat-icon>
                      </button>
                    }
                  </div>
                }
              </div>
            }
          </div>

          <!-- Saved Operator Investigation Cases (Firestore) -->
          <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl p-4 shadow-sm flex flex-col gap-3">
            <div class="flex items-center justify-between">
              <h2 class="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Raporty i sprawy SOC (Firestore)
              </h2>
              <span class="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                {{ firebaseStore.operatorCases().length }}
              </span>
            </div>

            @if (!firebaseStore.isSignedIn()) {
              <p class="text-xs text-slate-500 dark:text-slate-400">
                Po zalogowaniu Google możesz utrwalać ustalenia AI i inspekcje stacji jako sprawy Zero Trust w Firestore.
              </p>
            } @else if (firebaseStore.operatorCases().length === 0) {
              <p class="text-xs text-slate-500 dark:text-slate-400">
                Brak zapisanych spraw. Kliknij „Zapisz jako sprawę SOC” pod dowolną odpowiedzią asystenta.
              </p>
            } @else {
              <div class="flex flex-col gap-2 max-h-64 overflow-y-auto pr-1">
                @for (item of firebaseStore.operatorCases(); track item.caseId) {
                  <div class="p-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-800/40 flex flex-col gap-1.5">
                    <div class="flex items-center justify-between gap-2">
                      <span class="text-[10px] font-mono font-semibold text-sky-700 dark:text-sky-400">
                        {{ item.stationCode }}
                      </span>
                      <span
                        [class]="
                          item.status === 'resolved'
                            ? 'px-1.5 py-0.5 rounded text-[10px] font-semibold bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300'
                            : 'px-1.5 py-0.5 rounded text-[10px] font-semibold bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300'
                        "
                      >
                        {{ item.status === 'resolved' ? 'ZAMKNIĘTA' : 'OTWARTA' }}
                      </span>
                    </div>
                    <div class="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {{ item.title }}
                    </div>
                    <p class="text-[11px] text-slate-600 dark:text-slate-400 line-clamp-2">
                      {{ previewPlainText(item.summary) }}
                    </p>
                    <div class="flex items-center justify-end gap-2 pt-1">
                      @if (item.status === 'open') {
                        <button
                          type="button"
                          (click)="firebaseStore.resolveOperatorCase(item.caseId)"
                          class="inline-flex items-center gap-1 text-[11px] font-semibold text-emerald-700 dark:text-emerald-400 hover:underline cursor-pointer"
                        >
                          <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">check_circle</mat-icon>
                          <span>Zamknij</span>
                        </button>
                      }
                      <button
                        type="button"
                        (click)="firebaseStore.deleteOperatorCase(item.caseId)"
                        class="inline-flex items-center gap-1 text-[11px] font-semibold text-rose-600 dark:text-rose-400 hover:underline cursor-pointer"
                      >
                        <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">delete</mat-icon>
                        <span>Usuń</span>
                      </button>
                    </div>
                  </div>
                }
              </div>
            }
          </div>
        </aside>

        <!-- Main Right Column: Grounding Tabs + Chat Thread + Voice Transcription (8 cols) -->
        <div class="lg:col-span-8 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-sm flex flex-col overflow-hidden">
          <!-- Mode Switcher & Quick Prompts -->
          <div class="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-col gap-3 bg-slate-50/70 dark:bg-slate-900">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="Tryb pracy Gemini AI">
                <button
                  type="button"
                  data-testid="ai-mode-chat-btn"
                  (click)="activeMode.set('chat')"
                  [class]="modeTabClass('chat')"
                >
                  <mat-icon class="!text-sm !w-4 !h-4 leading-none">forum</mat-icon>
                  <span>Czat wieloturowy</span>
                </button>
                <button
                  type="button"
                  data-testid="ai-mode-search-btn"
                  (click)="activeMode.set('search')"
                  [class]="modeTabClass('search')"
                >
                  <mat-icon class="!text-sm !w-4 !h-4 leading-none">travel_explore</mat-icon>
                  <span>Google Search Grounding</span>
                </button>
                <button
                  type="button"
                  data-testid="ai-mode-maps-btn"
                  (click)="activeMode.set('maps')"
                  [class]="modeTabClass('maps')"
                >
                  <mat-icon class="!text-sm !w-4 !h-4 leading-none">pin_drop</mat-icon>
                  <span>Google Maps Grounding</span>
                </button>
              </div>

              @if (activeMode() === 'maps') {
                <button
                  type="button"
                  data-testid="ai-geolocate-btn"
                  (click)="detectOperatorLocation()"
                  class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold bg-sky-50 dark:bg-sky-950 text-sky-800 dark:text-sky-300 border border-sky-200 dark:border-sky-800 hover:bg-sky-100 dark:hover:bg-sky-900 transition-colors cursor-pointer"
                >
                  <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">my_location</mat-icon>
                  <span>
                    {{ geoCoords() ? 'GPS: ' + geoCoords()!.lat.toFixed(3) + ', ' + geoCoords()!.lng.toFixed(3) : 'Użyj mojej lokalizacji' }}
                  </span>
                </button>
              }
            </div>

            <!-- Quick Action Prompts -->
            <div class="flex flex-wrap items-center gap-1.5">
              @for (preset of quickPrompts; track preset.id) {
                <button
                  type="button"
                  (click)="applyQuickPrompt(preset)"
                  class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-medium bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 hover:border-sky-400 dark:hover:border-sky-500 transition-colors cursor-pointer"
                >
                  <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none text-sky-600 dark:text-sky-400">auto_awesome</mat-icon>
                  <span>{{ preset.label }}</span>
                </button>
              }
            </div>
          </div>

          <!-- Scrollable Conversation Thread -->
          <div
            data-testid="ai-chat-thread"
            class="flex-1 min-h-[420px] max-h-[620px] overflow-y-auto p-5 flex flex-col gap-4"
          >
            @if (displayedMessages().length === 0) {
              <div class="my-auto text-center max-w-md mx-auto py-10 flex flex-col items-center gap-2.5">
                <mat-icon class="!text-4xl !w-10 !h-10 text-sky-600 dark:text-sky-400">security</mat-icon>
                <h3 class="text-sm font-bold text-slate-900 dark:text-slate-100">
                  Gotowy do analizy korytarza Pomorskie AQI Zero Trust
                </h3>
                <p class="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                  Zadaj pytanie o incydent spoofingowy, poproś o sprawdzenie aktualnych norm PM2.5 przez Google Search, wyszukaj obiekty referencyjne w Google Maps lub nagraj notatkę głosową mikrofonem.
                </p>
              </div>
            }

            @for (msg of displayedMessages(); track msg.id) {
              <article
                [attr.data-testid]="'ai-message-' + msg.role"
                [class]="
                  msg.role === 'user'
                    ? 'self-end max-w-[85%] bg-slate-900 dark:bg-sky-700 text-white rounded-2xl rounded-tr-sm px-4 py-3 shadow-sm'
                    : 'self-start w-full max-w-[95%] bg-slate-50/90 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700 text-slate-900 dark:text-slate-100 rounded-2xl rounded-tl-sm px-5 py-4 shadow-sm'
                "
              >
                <div
                  [class]="
                    msg.role === 'user'
                      ? 'flex flex-wrap items-center gap-2 mb-2 text-[10px] font-mono text-slate-200'
                      : 'flex flex-wrap items-center gap-2 mb-3 pb-2 border-b border-slate-200/70 dark:border-slate-700/70 text-[10px] font-mono text-slate-500 dark:text-slate-400'
                  "
                >
                  <span
                    [class]="
                      msg.role === 'user'
                        ? 'font-bold text-white'
                        : 'font-bold text-sky-800 dark:text-sky-300'
                    "
                    >{{ msg.role === 'user' ? 'Operator SOC' : 'Asystent Gemini' }}</span
                  >
                  <span>·</span>
                  <span>{{ msg.modelUsed }}</span>
                  <span>·</span>
                  <span>{{ modeBadgeLabel(msg.mode) }}</span>
                  <span>·</span>
                  <span>{{ msg.createdAtLabel }}</span>
                </div>

                <app-ai-markdown-message [text]="msg.text" [role]="msg.role" />

                @if (msg.webSources && msg.webSources.length > 0) {
                  <div class="mt-3 pt-2.5 border-t border-slate-200 dark:border-slate-700">
                    <div class="text-[10px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">
                      Źródła Google Search Grounding
                    </div>
                    <div class="flex flex-wrap gap-1.5">
                      @for (src of msg.webSources; track src.uri) {
                        <a
                          [href]="src.uri"
                          target="_blank"
                          rel="noopener noreferrer"
                          class="inline-flex items-center gap-1 px-2 py-1 rounded-md text-[11px] font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-600 text-sky-700 dark:text-sky-300 hover:underline"
                        >
                          <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">open_in_new</mat-icon>
                          <span>{{ src.title }}</span>
                        </a>
                      }
                    </div>
                  </div>
                }

                @if (msg.mapPlaces && msg.mapPlaces.length > 0) {
                  <div class="mt-3 pt-2.5 border-t border-slate-200 dark:border-slate-700">
                    <div class="text-[10px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">
                      Miejsca Google Maps Grounding
                    </div>
                    <div class="flex flex-col gap-1.5">
                      @for (place of msg.mapPlaces; track place.uri) {
                        <a
                          [href]="place.uri"
                          target="_blank"
                          rel="noopener noreferrer"
                          class="p-2 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:border-sky-400 transition-colors flex flex-col gap-0.5"
                        >
                          <div class="flex items-center gap-1.5 text-xs font-semibold text-sky-700 dark:text-sky-300">
                            <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">place</mat-icon>
                            <span>{{ place.title }}</span>
                          </div>
                          @if (place.snippet) {
                            <p class="text-[11px] text-slate-600 dark:text-slate-400">{{ place.snippet }}</p>
                          }
                        </a>
                      }
                    </div>
                  </div>
                }

                @if (msg.role === 'assistant') {
                  <div class="mt-3 pt-2.5 border-t border-slate-200/70 dark:border-slate-700/70 flex flex-wrap items-center justify-end gap-3">
                    <button
                      type="button"
                      data-testid="ai-copy-msg-btn"
                      (click)="copyAssistantMessage(msg)"
                      class="inline-flex items-center gap-1 text-[11px] font-semibold text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white cursor-pointer"
                    >
                      <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">{{
                        copiedMessageId() === msg.id ? 'check' : 'content_copy'
                      }}</mat-icon>
                      <span>{{ copiedMessageId() === msg.id ? 'Skopiowano' : 'Kopiuj' }}</span>
                    </button>
                    <button
                      type="button"
                      (click)="saveFindingToFirestore(msg)"
                      class="inline-flex items-center gap-1 text-[11px] font-semibold text-sky-700 dark:text-sky-400 hover:underline cursor-pointer"
                    >
                      <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">bookmark_add</mat-icon>
                      <span>Zapisz jako sprawę SOC (Firestore)</span>
                    </button>
                  </div>
                }
              </article>
            }

            @if (aiLoading()) {
              <div class="self-start bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-2xl px-4 py-3 text-xs text-slate-600 dark:text-slate-300 flex items-center gap-2">
                <mat-icon class="!text-base !w-4 !h-4 animate-spin text-sky-600 dark:text-sky-400">progress_activity</mat-icon>
                <span>Przetwarzanie zapytania w Gemini API...</span>
              </div>
            }
          </div>

          @if (aiError(); as errText) {
            <div class="mx-4 mb-2 px-3.5 py-2.5 rounded-xl bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800 text-xs text-rose-800 dark:text-rose-200 flex items-center justify-between gap-2">
              <div class="flex items-center gap-2">
                <mat-icon class="!text-sm !w-4 !h-4 shrink-0">warning</mat-icon>
                <span>{{ errText }}</span>
              </div>
              <button
                type="button"
                (click)="aiError.set(null)"
                aria-label="Zamknij błąd"
                class="cursor-pointer p-0.5"
              >
                <mat-icon class="!text-sm !w-4 !h-4 leading-none">close</mat-icon>
              </button>
            </div>
          }

          <!-- Composer + Microphone Transcription Controls -->
          <form
            [formGroup]="composerForm"
            (ngSubmit)="submitPrompt()"
            class="p-4 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900 flex flex-col gap-2.5"
          >
            <textarea
              data-testid="ai-prompt-input"
              formControlName="prompt"
              rows="3"
              [placeholder]="composerPlaceholder()"
              (keydown.control.enter)="submitPrompt()"
              class="w-full px-3.5 py-2.5 text-xs rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-sky-500 resize-y"
            ></textarea>

            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex flex-wrap items-center gap-2">
                @if (!isRecording()) {
                  <button
                    type="button"
                    data-testid="ai-mic-record-btn"
                    [disabled]="transcribingAudio() || aiLoading()"
                    (click)="startAudioRecording()"
                    class="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-700 disabled:opacity-50 transition-colors cursor-pointer"
                  >
                    <mat-icon class="!text-sm !w-4 !h-4 leading-none text-rose-600 dark:text-rose-400">mic</mat-icon>
                    <span>{{ transcribingAudio() ? 'Transkrypcja (gemini-3.5-transcribe)...' : 'Nagraj notatkę głosową' }}</span>
                  </button>
                } @else {
                  <button
                    type="button"
                    data-testid="ai-mic-stop-btn"
                    (click)="stopAudioRecording()"
                    class="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold bg-rose-600 hover:bg-rose-700 text-white transition-colors cursor-pointer"
                  >
                    <mat-icon class="!text-sm !w-4 !h-4 leading-none">stop_circle</mat-icon>
                    <span>Zatrzymaj i transkrybuj ({{ recordingSeconds() }} s)</span>
                  </button>
                }
              </div>

              <button
                type="submit"
                data-testid="ai-send-btn"
                [disabled]="composerForm.invalid || aiLoading() || isRecording()"
                class="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-slate-900 dark:bg-sky-600 text-white hover:bg-slate-800 dark:hover:bg-sky-500 disabled:opacity-50 transition-colors cursor-pointer"
              >
                <mat-icon class="!text-sm !w-4 !h-4 leading-none">send</mat-icon>
                <span>{{ activeMode() === 'search' ? 'Szukaj z Google' : activeMode() === 'maps' ? 'Analizuj z Google Maps' : 'Wyślij do Gemini' }}</span>
              </button>
            </div>
          </form>
        </div>
      </div>
    </section>
  `,
})
export class AiAssistantView {
  private readonly platformId = inject(PLATFORM_ID);
  private readonly destroyRef = inject(DestroyRef);
  readonly store = inject(TelemetryStore);
  readonly firebaseStore = inject(FirebaseSocStore);

  readonly activeMode = signal<'chat' | 'search' | 'maps'>('chat');
  readonly selectedModel = signal<AiModelOption>('gemini-3.1-flash-lite');
  readonly selectedPersona = signal<AiPersonaOption>('soc_architect');
  readonly thinkingLevel = signal<'low' | 'medium' | 'high'>('medium');
  readonly includeTelemetryContext = signal<boolean>(true);
  readonly geoCoords = signal<{ lat: number; lng: number } | null>(null);

  readonly aiLoading = signal<boolean>(false);
  readonly aiError = signal<string | null>(null);
  readonly isRecording = signal<boolean>(false);
  readonly recordingSeconds = signal<number>(0);
  readonly transcribingAudio = signal<boolean>(false);
  readonly copiedMessageId = signal<string | null>(null);

  private readonly localMessages = signal<LocalAiMessage[]>([]);
  private readonly messageGroundings = new Map<
    string,
    {
      webSources?: { uri: string; title: string }[];
      mapPlaces?: { uri: string; title: string; snippet?: string }[];
    }
  >();

  private mediaRecorder: MediaRecorder | null = null;
  private audioChunks: Blob[] = [];
  private recordTimerHandle: ReturnType<typeof setInterval> | null = null;
  private activeMediaStream: MediaStream | null = null;

  readonly composerForm = new FormGroup({
    prompt: new FormControl('', {
      nonNullable: true,
      validators: [Validators.required, Validators.minLength(2), Validators.maxLength(8000)],
    }),
  });

  readonly quickPrompts: QuickPromptPreset[] = [
    {
      id: 'spoof-rca',
      label: 'Analiza spoofing/MITM Gdańsk',
      mode: 'chat',
      prompt:
        'Przeprowadź analizę przyczyn źródłowych (RCA) incydentu spoofingowego na stacji aq-gdansk-001 i wskaż zalecane działania Zero Trust (Ed25519 + mTLS + WORM).',
    },
    {
      id: 'cra-audit',
      label: 'Audyt CRA Annex I & NIS2',
      mode: 'chat',
      prompt:
        'Oceń aktualny stan naszych węzłów mTLS oraz rotacji certyfikatów pod kątem wymagań CRA Annex I i NIS2 Art. 21(2).',
    },
    {
      id: 'who-search',
      label: 'Normy PM2.5 WHO/GIOŚ (Search)',
      mode: 'search',
      prompt:
        'Jakie są aktualne wytyczne WHO i progi informowania GIOŚ w Polsce dla pyłów PM2.5 i PM10 w odniesieniu do naszych odczytów na Pomorzu?',
    },
    {
      id: 'maps-corridor',
      label: 'Infrastruktura GIOŚ Pomorskie (Maps)',
      mode: 'maps',
      prompt:
        'Wskaż kluczowe stacje pomiarowe jakości powietrza, porty i tereny przemysłowe w korytarzu Ustka – Słupsk – Gdynia – Gdańsk, które wpływają na gradient PM2.5 i NO2.',
    },
  ];

  readonly displayedMessages = computed<LocalAiMessage[]>(() => {
    if (this.firebaseStore.isSignedIn() && this.firebaseStore.activeSessionId()) {
      return this.firebaseStore.activeSessionMessages().map((m) => {
        const key = `${m.role}:${m.text.slice(0, 60)}`;
        const ground = this.messageGroundings.get(key);
        return {
          id: m.messageId,
          role: m.role,
          mode: m.mode,
          text: m.text,
          modelUsed: m.modelUsed,
          createdAtLabel: m.createdAtLabel,
          webSources: ground?.webSources,
          mapPlaces: ground?.mapPlaces,
        };
      });
    }
    return this.localMessages();
  });

  constructor() {
    effect(() => {
      const selected = this.store.selectedStation();
      if (selected && !this.geoCoords()) {
        this.geoCoords.set({ lat: selected.location.lat, lng: selected.location.lon });
      }
    });

    this.destroyRef.onDestroy(() => {
      this.cleanupRecordingResources();
    });
  }

  modeTabClass(mode: 'chat' | 'search' | 'maps'): string {
    const active = this.activeMode() === mode;
    return active
      ? 'inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-900 dark:bg-sky-600 text-white cursor-pointer transition-colors'
      : 'inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-white dark:bg-slate-800 text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-700 cursor-pointer transition-colors';
  }

  modeBadgeLabel(mode: AiMessageMode): string {
    switch (mode) {
      case 'search':
        return 'Google Search';
      case 'maps':
        return 'Google Maps';
      case 'transcribe':
        return 'Audio Transcribe';
      default:
        return 'Czat SOC';
    }
  }

  composerPlaceholder(): string {
    switch (this.activeMode()) {
      case 'search':
        return 'Wpisz pytanie weryfikowane na bieżąco przez Google Search (np. normy GIOŚ / WHO)...';
      case 'maps':
        return 'Zapytaj o stacje, drogi lub obiekty przemysłowe w okolicy na Google Maps...';
      default:
        return 'Zadaj pytanie architektowi Zero Trust lub nagraj notatkę głosową mikrofonem (Ctrl+Enter wysyła)...';
    }
  }

  onModelChange(event: Event): void {
    const val = (event.target as HTMLSelectElement | null)?.value;
    this.selectedModel.set(val === 'gemini-3.1-flash-lite' ? 'gemini-3.1-flash-lite' : 'gemini-4-hydrogen');
  }

  onPersonaChange(event: Event): void {
    const val = (event.target as HTMLSelectElement | null)?.value;
    if (val === 'incident_responder' || val === 'environmental_analyst') {
      this.selectedPersona.set(val);
    } else {
      this.selectedPersona.set('soc_architect');
    }
  }

  onThinkingChange(event: Event): void {
    const val = (event.target as HTMLSelectElement | null)?.value;
    if (val === 'low' || val === 'high') {
      this.thinkingLevel.set(val);
    } else {
      this.thinkingLevel.set('medium');
    }
  }

  onTelemetryContextToggle(event: Event): void {
    const checked = (event.target as HTMLInputElement | null)?.checked ?? true;
    this.includeTelemetryContext.set(checked);
  }

  applyQuickPrompt(preset: QuickPromptPreset): void {
    this.activeMode.set(preset.mode);
    this.composerForm.controls.prompt.setValue(preset.prompt);
  }

  async startNewSession(): Promise<void> {
    if (!this.firebaseStore.isSignedIn()) return;
    await this.firebaseStore.createChatSession(
      `Analiza SOC — ${this.store.selectedStation()?.stationCode ?? 'Pomorze'}`,
      this.selectedPersona(),
      this.selectedModel()
    );
  }

  detectOperatorLocation(): void {
    if (!isPlatformBrowser(this.platformId) || !navigator.geolocation) {
      this.aiError.set('Geolokalizacja przeglądarki jest niedostępna — używam współrzędnych wybranej stacji.');
      return;
    }
    navigator.geolocation.getCurrentPosition(
      (pos) => {
        this.geoCoords.set({
          lat: pos.coords.latitude,
          lng: pos.coords.longitude,
        });
        this.store.showToast(
          'info',
          'Zaktualizowano pozycję GPS',
          `Użyto współrzędnych ${pos.coords.latitude.toFixed(4)}, ${pos.coords.longitude.toFixed(4)} dla Google Maps Grounding.`
        );
      },
      () => {
        this.aiError.set('Brak zgody na geolokalizację — użyto współrzędnych wybranej stacji pomorskiej.');
      },
      { timeout: 6000 }
    );
  }

  async submitPrompt(): Promise<void> {
    if (this.composerForm.invalid || this.aiLoading()) return;
    const promptText = this.composerForm.controls.prompt.value.trim();
    if (!promptText) return;

    this.aiError.set(null);
    this.aiLoading.set(true);
    const mode = this.activeMode();
    const model = this.selectedModel();
    this.composerForm.controls.prompt.setValue('');

    let activeCloudSessionId = this.firebaseStore.activeSessionId();
    if (this.firebaseStore.isSignedIn() && !activeCloudSessionId) {
      activeCloudSessionId = await this.firebaseStore.createChatSession(
        promptText.slice(0, 60),
        this.selectedPersona(),
        model
      );
    }

    const userMsg: LocalAiMessage = {
      id: `u_${Date.now()}`,
      role: 'user',
      mode,
      text: promptText,
      modelUsed: model,
      createdAtLabel: 'teraz',
    };
    this.localMessages.update((list) => [...list, userMsg]);

    if (this.firebaseStore.isSignedIn() && activeCloudSessionId) {
      try {
        await this.firebaseStore.appendMessageAtomically(activeCloudSessionId, {
          role: 'user',
          mode,
          text: promptText,
          modelUsed: model,
          sourceTitles: [],
        });
      } catch {
        // Non-blocking fallback: local thread stays interactive
      }
    }

    const telemetryContext = this.includeTelemetryContext()
      ? buildTelemetryContextSummary(
          this.store.stations(),
          this.store.anomalies(),
          this.store.selectedStationCode()
        )
      : undefined;

    try {
      let assistantText = '';
      let modelUsed: string = model;
      let webSources: { uri: string; title: string }[] | undefined;
      let mapPlaces: { uri: string; title: string; snippet?: string }[] | undefined;

      if (mode === 'search') {
        const res = await fetch('/api/ai/search', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ query: promptText, telemetryContext }),
        });
        const data = (await res.json()) as {
          text?: string;
          modelUsed?: string;
          webSources?: { uri: string; title: string }[];
          error?: string;
        };
        if (!res.ok) throw new Error(data.error || 'Błąd Google Search Grounding.');
        assistantText = data.text || 'Brak odpowiedzi.';
        modelUsed = data.modelUsed || 'gemini-4-hydrogen';
        webSources = data.webSources;
      } else if (mode === 'maps') {
        const coords = this.geoCoords();
        const res = await fetch('/api/ai/maps', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            query: promptText,
            lat: coords?.lat,
            lng: coords?.lng,
          }),
        });
        const data = (await res.json()) as {
          text?: string;
          modelUsed?: string;
          mapPlaces?: { uri: string; title: string; snippet?: string }[];
          error?: string;
        };
        if (!res.ok) throw new Error(data.error || 'Błąd Google Maps Grounding.');
        assistantText = data.text || 'Brak odpowiedzi.';
        modelUsed = data.modelUsed || 'gemini-4-hydrogen';
        mapPlaces = data.mapPlaces;
      } else {
        const historyPayload = this.displayedMessages()
          .slice(-18)
          .map((m) => ({
            role: m.role === 'assistant' ? 'model' : 'user',
            text: m.text,
          }));
        if (
          historyPayload.length === 0 ||
          historyPayload[historyPayload.length - 1].text !== promptText
        ) {
          historyPayload.push({ role: 'user', text: promptText });
        }

        const res = await fetch('/api/ai/chat', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            messages: historyPayload,
            model,
            persona: this.selectedPersona(),
            thinkingLevel: this.thinkingLevel(),
            telemetryContext,
          }),
        });
        const data = (await res.json()) as {
          text?: string;
          modelUsed?: string;
          error?: string;
        };
        if (!res.ok) throw new Error(data.error || 'Błąd odpowiedzi czatu Gemini.');
        assistantText = data.text || 'Brak odpowiedzi.';
        modelUsed = data.modelUsed || model;
      }

      if (webSources || mapPlaces) {
        this.messageGroundings.set(`assistant:${assistantText.slice(0, 60)}`, {
          webSources,
          mapPlaces,
        });
      }

      const assistantMsg: LocalAiMessage = {
        id: `a_${Date.now()}`,
        role: 'assistant',
        mode,
        text: assistantText,
        modelUsed,
        createdAtLabel: 'teraz',
        webSources,
        mapPlaces,
      };
      this.localMessages.update((list) => [...list, assistantMsg]);

      if (this.firebaseStore.isSignedIn() && activeCloudSessionId) {
        const sourceTitles = [
          ...(webSources?.map((w) => w.title) ?? []),
          ...(mapPlaces?.map((p) => p.title) ?? []),
        ];
        try {
          await this.firebaseStore.appendMessageAtomically(activeCloudSessionId, {
            role: 'assistant',
            mode,
            text: assistantText,
            modelUsed,
            sourceTitles,
          });
        } catch {
          // Non-blocking fallback
        }
      }
    } catch (err) {
      this.aiError.set(err instanceof Error ? err.message : 'Błąd komunikacji z Gemini API.');
    } finally {
      this.aiLoading.set(false);
    }
  }

  async saveFindingToFirestore(msg: LocalAiMessage): Promise<void> {
    if (!this.firebaseStore.isSignedIn()) {
      this.store.showToast(
        'info',
        'Wymagane logowanie Google',
        'Zaloguj się kontem Google, aby zapisać wynik analizy AI jako sprawę SOC w Firestore.'
      );
      return;
    }
    const station = this.store.selectedStation();
    try {
      await this.firebaseStore.saveOperatorCase({
        stationCode: station?.stationCode ?? 'aq-ustka-001',
        category: 'ai_finding',
        title: `Analiza AI (${this.modeBadgeLabel(msg.mode)}) — ${station?.stationCode ?? 'Pomorze'}`,
        summary: msg.text,
        severity: msg.text.toLowerCase().includes('krytycz') || msg.text.toLowerCase().includes('spoofing')
          ? 'warning'
          : 'info',
      });
      this.store.showToast(
        'success',
        'Zapisano sprawę SOC w Firestore',
        `Wnioski z analizy (${msg.modelUsed}) zostały utrwalone w chmurze.`
      );
    } catch {
      this.store.showToast('danger', 'Błąd zapisu w Firestore', 'Sprawdź uprawnienia lub połączenie.');
    }
  }

  previewPlainText(raw: string): string {
    return stripMarkdownForPreview(raw);
  }

  async copyAssistantMessage(msg: LocalAiMessage): Promise<void> {
    if (!isPlatformBrowser(this.platformId) || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(msg.text);
      this.copiedMessageId.set(msg.id);
      setTimeout(() => {
        if (this.copiedMessageId() === msg.id) {
          this.copiedMessageId.set(null);
        }
      }, 1800);
    } catch {
      // Clipboard blocked in non-focused context
    }
  }

  async startAudioRecording(): Promise<void> {
    if (!isPlatformBrowser(this.platformId)) return;
    if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
      this.aiError.set('Twoja przeglądarka nie obsługuje nagrywania audio z mikrofonu (MediaRecorder).');
      return;
    }
    this.aiError.set(null);
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      this.activeMediaStream = stream;
      this.audioChunks = [];
      const recorder = new MediaRecorder(stream);
      this.mediaRecorder = recorder;

      recorder.ondataavailable = (ev) => {
        if (ev.data && ev.data.size > 0) {
          this.audioChunks.push(ev.data);
        }
      };

      recorder.onstop = () => {
        const mime = recorder.mimeType || 'audio/webm';
        const blob = new Blob(this.audioChunks, { type: mime });
        this.cleanupRecordingResources();
        void this.sendAudioForTranscription(blob, mime);
      };

      recorder.start();
      this.isRecording.set(true);
      this.recordingSeconds.set(0);
      this.recordTimerHandle = setInterval(() => {
        this.recordingSeconds.update((s) => s + 1);
      }, 1000);
    } catch {
      this.cleanupRecordingResources();
      this.aiError.set('Brak dostępu do mikrofonu lub odrzucono uprawnienia przeglądarki.');
    }
  }

  stopAudioRecording(): void {
    if (this.mediaRecorder && this.mediaRecorder.state !== 'inactive') {
      this.mediaRecorder.stop();
    } else {
      this.cleanupRecordingResources();
    }
  }

  private cleanupRecordingResources(): void {
    this.isRecording.set(false);
    if (this.recordTimerHandle !== null) {
      clearInterval(this.recordTimerHandle);
      this.recordTimerHandle = null;
    }
    if (this.activeMediaStream) {
      for (const track of this.activeMediaStream.getTracks()) {
        track.stop();
      }
      this.activeMediaStream = null;
    }
  }

  private async sendAudioForTranscription(blob: Blob, mimeType: string): Promise<void> {
    if (blob.size < 256) {
      this.aiError.set('Nagranie było zbyt krótkie — spróbuj ponownie.');
      return;
    }
    this.transcribingAudio.set(true);
    try {
      const base64 = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onloadend = () => resolve(String(reader.result ?? ''));
        reader.onerror = () => reject(new Error('Nie udało się odczytać pliku audio.'));
        reader.readAsDataURL(blob);
      });

      const res = await fetch('/api/ai/transcribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ audioBase64: base64, mimeType }),
      });
      const data = (await res.json()) as {
        transcript?: string;
        modelUsed?: string;
        error?: string;
      };
      if (!res.ok) {
        throw new Error(data.error || 'Błąd transkrypcji audio Gemini.');
      }
      const transcript = (data.transcript ?? '').trim();
      if (!transcript) {
        this.aiError.set('Nie rozpoznano mowy w nagraniu.');
        return;
      }
      const modelUsed = data.modelUsed || 'gemini-3.5-transcribe';
      const existing = this.composerForm.controls.prompt.value.trim();
      const combined = existing ? `${existing}\n${transcript}` : transcript;
      this.composerForm.controls.prompt.setValue(combined);
      this.store.showToast(
        'success',
        'Transkrypcja audio gotowa',
        `Rozpoznany tekst z modelu ${modelUsed} wstawiono do pola wiadomości.`
      );
    } catch (err) {
      this.aiError.set(err instanceof Error ? err.message : 'Błąd transkrypcji audio.');
    } finally {
      this.transcribingAudio.set(false);
    }
  }
}
