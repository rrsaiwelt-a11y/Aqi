import { isPlatformBrowser } from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  PLATFORM_ID,
  computed,
  inject,
  input,
  signal,
} from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { InlineSpan, parseMarkdownBlocks } from '../core/markdown-formatter';

@Component({
  changeDetection: ChangeDetectionStrategy.OnPush,
  selector: 'app-ai-inline-spans',
  template: `
    @for (span of spans(); track $index) {
      @switch (span.kind) {
        @case ('text') {
          <span>{{ span.text }}</span>
        }
        @case ('code') {
          <code
            [class]="
              role() === 'user'
                ? 'font-mono text-[11.5px] px-1.5 py-0.5 rounded-md bg-white/15 text-sky-100 border border-white/25 break-words'
                : 'font-mono text-[11.5px] px-1.5 py-0.5 rounded-md bg-sky-50 dark:bg-slate-900 text-sky-800 dark:text-sky-300 border border-sky-200/80 dark:border-slate-700 break-words'
            "
            >{{ span.text }}</code
          >
        }
        @case ('bold') {
          <strong
            [class]="
              role() === 'user'
                ? 'font-semibold text-white'
                : 'font-semibold text-slate-950 dark:text-white'
            "
          >
            <app-ai-inline-spans [spans]="span.children" [role]="role()" />
          </strong>
        }
        @case ('italic') {
          <em class="italic">
            <app-ai-inline-spans [spans]="span.children" [role]="role()" />
          </em>
        }
        @case ('bold_italic') {
          <strong
            [class]="
              role() === 'user'
                ? 'font-semibold italic text-white'
                : 'font-semibold italic text-slate-950 dark:text-white'
            "
          >
            <app-ai-inline-spans [spans]="span.children" [role]="role()" />
          </strong>
        }
        @case ('strike') {
          <del class="line-through opacity-75">
            <app-ai-inline-spans [spans]="span.children" [role]="role()" />
          </del>
        }
        @case ('link') {
          <a
            [href]="span.href"
            target="_blank"
            rel="noopener noreferrer"
            [class]="
              role() === 'user'
                ? 'underline decoration-sky-200 text-sky-100 hover:text-white'
                : 'underline decoration-sky-500/60 text-sky-700 dark:text-sky-300 hover:text-sky-900 dark:hover:text-sky-200'
            "
            >{{ span.label }}</a
          >
        }
        @case ('break') {
          <br />
        }
      }
    }
  `,
})
export class AiInlineSpans {
  readonly spans = input.required<readonly InlineSpan[]>();
  readonly role = input<'user' | 'assistant'>('assistant');
}

@Component({
  changeDetection: ChangeDetectionStrategy.OnPush,
  selector: 'app-ai-markdown-message',
  imports: [MatIconModule, AiInlineSpans],
  template: `
    <div
      data-testid="ai-formatted-message"
      [class]="
        role() === 'user'
          ? 'flex flex-col gap-2 text-[13px] leading-relaxed text-white break-words'
          : 'flex flex-col gap-2.5 text-[13px] leading-relaxed text-slate-700 dark:text-slate-200 break-words'
      "
    >
      @for (block of blocks(); track $index) {
        @switch (block.kind) {
          @case ('heading') {
            @switch (block.level) {
              @case (1) {
                <h1
                  [class]="
                    role() === 'user'
                      ? 'text-[15px] font-bold tracking-tight text-white border-b border-white/25 pb-1.5 mt-2 first:mt-0'
                      : 'text-[15px] font-bold tracking-tight text-slate-950 dark:text-white border-b border-slate-200 dark:border-slate-700 pb-1.5 mt-2 first:mt-0'
                  "
                >
                  <app-ai-inline-spans [spans]="block.spans" [role]="role()" />
                </h1>
              }
              @case (2) {
                <h2
                  [class]="
                    role() === 'user'
                      ? 'text-[14px] font-bold tracking-tight text-white border-b border-white/20 pb-1 mt-2 first:mt-0'
                      : 'text-[14px] font-bold tracking-tight text-slate-900 dark:text-white border-b border-slate-200/80 dark:border-slate-700/80 pb-1 mt-2 first:mt-0'
                  "
                >
                  <app-ai-inline-spans [spans]="block.spans" [role]="role()" />
                </h2>
              }
              @case (3) {
                <h3
                  [class]="
                    role() === 'user'
                      ? 'text-[13.5px] font-bold text-white border-l-2 border-sky-200 pl-2.5 mt-2 first:mt-0'
                      : 'text-[13.5px] font-bold text-slate-900 dark:text-slate-50 border-l-2 border-sky-500 pl-2.5 mt-2 first:mt-0'
                  "
                >
                  <app-ai-inline-spans [spans]="block.spans" [role]="role()" />
                </h3>
              }
              @case (4) {
                <h4
                  [class]="
                    role() === 'user'
                      ? 'text-[13px] font-semibold text-white bg-white/10 border-l-2 border-sky-200 px-2.5 py-1 rounded-r-md mt-1.5 first:mt-0'
                      : 'text-[13px] font-semibold text-slate-900 dark:text-slate-100 bg-sky-50/80 dark:bg-sky-950/40 border-l-2 border-sky-500 px-2.5 py-1.5 rounded-r-lg mt-1.5 first:mt-0'
                  "
                >
                  <app-ai-inline-spans [spans]="block.spans" [role]="role()" />
                </h4>
              }
            }
          }

          @case ('paragraph') {
            <p class="m-0">
              <app-ai-inline-spans [spans]="block.spans" [role]="role()" />
            </p>
          }

          @case ('unordered_list') {
            <ul class="m-0 p-0 list-none flex flex-col gap-2">
              @for (item of block.items; track $index) {
                <li class="flex items-start gap-2.5">
                  <span
                    aria-hidden="true"
                    [class]="
                      role() === 'user'
                        ? 'mt-[8px] w-1.5 h-1.5 rounded-full shrink-0 bg-sky-200'
                        : 'mt-[8px] w-1.5 h-1.5 rounded-full shrink-0 bg-sky-600 dark:bg-sky-400'
                    "
                  ></span>
                  <div class="flex-1 min-w-0">
                    <div>
                      <app-ai-inline-spans [spans]="item.spans" [role]="role()" />
                    </div>
                    @if (item.children.length > 0) {
                      <ul
                        [class]="
                          role() === 'user'
                            ? 'mt-1.5 p-0 list-none flex flex-col gap-1.5 pl-3 border-l border-white/25'
                            : 'mt-1.5 p-0 list-none flex flex-col gap-1.5 pl-3 border-l border-slate-200 dark:border-slate-700'
                        "
                      >
                        @for (sub of item.children; track $index) {
                          <li class="flex items-start gap-2">
                            <span
                              aria-hidden="true"
                              [class]="
                                role() === 'user'
                                  ? 'mt-[8px] w-1.5 h-1.5 rounded-full shrink-0 border border-sky-200'
                                  : 'mt-[8px] w-1.5 h-1.5 rounded-full shrink-0 border border-sky-600 dark:border-sky-400'
                              "
                            ></span>
                            <div class="flex-1 min-w-0">
                              <app-ai-inline-spans [spans]="sub.spans" [role]="role()" />
                            </div>
                          </li>
                        }
                      </ul>
                    }
                  </div>
                </li>
              }
            </ul>
          }

          @case ('ordered_list') {
            <ol class="m-0 p-0 list-none flex flex-col gap-2">
              @for (item of block.items; track $index; let idx = $index) {
                <li class="flex items-start gap-2.5">
                  <span
                    [class]="
                      role() === 'user'
                        ? 'mt-0.5 min-w-[1.35rem] h-[1.35rem] px-1 rounded-md bg-white/15 text-white font-mono text-[11px] font-semibold inline-flex items-center justify-center shrink-0 tabular-nums'
                        : 'mt-0.5 min-w-[1.35rem] h-[1.35rem] px-1 rounded-md bg-slate-200/80 dark:bg-slate-700 text-slate-800 dark:text-slate-100 font-mono text-[11px] font-semibold inline-flex items-center justify-center shrink-0 tabular-nums'
                    "
                    >{{ block.start + idx }}.</span
                  >
                  <div class="flex-1 min-w-0">
                    <div>
                      <app-ai-inline-spans [spans]="item.spans" [role]="role()" />
                    </div>
                    @if (item.children.length > 0) {
                      <ul
                        [class]="
                          role() === 'user'
                            ? 'mt-1.5 p-0 list-none flex flex-col gap-1.5 pl-3 border-l border-white/25'
                            : 'mt-1.5 p-0 list-none flex flex-col gap-1.5 pl-3 border-l border-slate-200 dark:border-slate-700'
                        "
                      >
                        @for (sub of item.children; track $index) {
                          <li class="flex items-start gap-2">
                            <span
                              aria-hidden="true"
                              [class]="
                                role() === 'user'
                                  ? 'mt-[8px] w-1.5 h-1.5 rounded-full shrink-0 border border-sky-200'
                                  : 'mt-[8px] w-1.5 h-1.5 rounded-full shrink-0 border border-sky-600 dark:border-sky-400'
                              "
                            ></span>
                            <div class="flex-1 min-w-0">
                              <app-ai-inline-spans [spans]="sub.spans" [role]="role()" />
                            </div>
                          </li>
                        }
                      </ul>
                    }
                  </div>
                </li>
              }
            </ol>
          }

          @case ('blockquote') {
            <blockquote
              [class]="
                role() === 'user'
                  ? 'm-0 border-l-2 border-sky-200 bg-white/10 px-3 py-2 rounded-r-lg flex flex-col gap-1.5'
                  : 'm-0 border-l-2 border-amber-500 bg-amber-50/70 dark:bg-amber-950/30 px-3 py-2 rounded-r-lg text-slate-800 dark:text-slate-200 flex flex-col gap-1.5'
              "
            >
              @for (para of block.paragraphs; track $index) {
                <p class="m-0">
                  <app-ai-inline-spans [spans]="para" [role]="role()" />
                </p>
              }
            </blockquote>
          }

          @case ('code_block') {
            <div class="rounded-xl border border-slate-800 bg-slate-950 text-slate-100 overflow-hidden my-1">
              <div class="flex items-center justify-between px-3 py-1.5 bg-slate-900 border-b border-slate-800 text-[10px] font-mono text-slate-400">
                <span class="uppercase tracking-wider">{{ block.language || 'kod' }}</span>
                <button
                  type="button"
                  (click)="copyCodeBlock(block.code, $index)"
                  class="inline-flex items-center gap-1 text-slate-300 hover:text-white cursor-pointer"
                  aria-label="Kopiuj blok kodu"
                >
                  <mat-icon class="!text-xs !w-3.5 !h-3.5 leading-none">{{
                    copiedCodeBlockIdx() === $index ? 'check' : 'content_copy'
                  }}</mat-icon>
                  <span>{{ copiedCodeBlockIdx() === $index ? 'Skopiowano' : 'Kopiuj' }}</span>
                </button>
              </div>
              <pre class="m-0 p-3 overflow-x-auto text-[11.5px] leading-relaxed font-mono text-slate-100"><code>{{ block.code }}</code></pre>
            </div>
          }

          @case ('table') {
            <div
              [class]="
                role() === 'user'
                  ? 'overflow-x-auto rounded-xl border border-white/25 my-1'
                  : 'overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 my-1'
              "
            >
              <table class="w-full text-left border-collapse text-xs">
                <thead>
                  <tr
                    [class]="
                      role() === 'user'
                        ? 'bg-white/10 border-b border-white/20'
                        : 'bg-slate-100 dark:bg-slate-800 border-b border-slate-200 dark:border-slate-700'
                    "
                  >
                    @for (hdr of block.headers; track $index) {
                      <th class="px-3 py-2 font-semibold">
                        <app-ai-inline-spans [spans]="hdr" [role]="role()" />
                      </th>
                    }
                  </tr>
                </thead>
                <tbody>
                  @for (row of block.rows; track $index) {
                    <tr
                      [class]="
                        role() === 'user'
                          ? 'border-b border-white/10 last:border-b-0'
                          : 'border-b border-slate-100 dark:border-slate-800 last:border-b-0'
                      "
                    >
                      @for (cell of row; track $index) {
                        <td class="px-3 py-2 align-top">
                          <app-ai-inline-spans [spans]="cell" [role]="role()" />
                        </td>
                      }
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          }

          @case ('divider') {
            <hr
              [class]="
                role() === 'user'
                  ? 'border-0 border-t border-white/20 my-1'
                  : 'border-0 border-t border-slate-200 dark:border-slate-700 my-1'
              "
            />
          }
        }
      }
    </div>
  `,
})
export class AiMarkdownMessage {
  private readonly platformId = inject(PLATFORM_ID);

  readonly text = input.required<string>();
  readonly role = input<'user' | 'assistant'>('assistant');

  readonly blocks = computed(() => parseMarkdownBlocks(this.text()));
  readonly copiedCodeBlockIdx = signal<number | null>(null);

  async copyCodeBlock(code: string, index: number): Promise<void> {
    if (!isPlatformBrowser(this.platformId) || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(code);
      this.copiedCodeBlockIdx.set(index);
      setTimeout(() => {
        if (this.copiedCodeBlockIdx() === index) {
          this.copiedCodeBlockIdx.set(null);
        }
      }, 1800);
    } catch {
      // Clipboard blocked in non-focused context
    }
  }
}
