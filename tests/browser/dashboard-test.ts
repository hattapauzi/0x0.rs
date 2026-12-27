// `test` for the dashboard's specs: none of them may make the page break its own security policy.
import { test as base, expect, type Page } from '@playwright/test';

export const test = base.extend<{ violations: string[] }>({
  violations: [
    async ({ context }, use) => {
      const seen: string[] = [];
      await context.exposeBinding('cspViolation', (_, violation: string) => void seen.push(violation));
      await context.addInitScript(() => {
        document.addEventListener('securitypolicyviolation', (event) => {
          const { violatedDirective, blockedURI, sourceFile } = event;
          void (window as unknown as { cspViolation(text: string): void }).cspViolation(
            `${violatedDirective} ${blockedURI} ${sourceFile}`,
          );
        });
      });
      await use(seen);
      expect(seen, 'violations of the content security policy').toEqual([]);
    },
    { auto: true },
  ],
});

const narrow = (page: Page) => page.viewportSize()!.width <= 760;

/** A link or button of the bar of pages: below 761 pixels most of them are under "More". */
export async function bar(page: Page, role: 'link' | 'button', name: string) {
  if (narrow(page) && !['Review', 'Files', 'Status'].includes(name)) {
    await page.getByRole('button', { name: 'More', exact: true }).click();
  }
  await page.getByRole('navigation', { name: 'Pages' }).getByRole(role, { name, exact: true }).click();
}

/** Below 761 pixels an open file hides the list. */
export async function toList(page: Page) {
  if (narrow(page)) await page.getByRole('button', { name: 'Back to the list' }).click();
}
