
const { test, expect } = require("@playwright/test");
const { randomUUID } = require("node:crypto");

const API_URL = "http://localhost:5000/api";

const email = `m4-library-${randomUUID()}@example.com`;
const password = `Test-${randomUUID()}!`;

test.beforeAll(async ({ request }) => {
  const response = await request.post(
    `${API_URL}/auth/register`,
    {
      data: {
        name: "Member 4 E2E Admin",
        email,
        password,
        workspaceType: "individual",
      },
    }
  );

  expect(response.status()).toBe(201);
});

async function login(page) {
  await page.goto("/login");

  await page.locator('input[type="email"]').fill(email);
  await page.locator('input[type="password"]').fill(password);

  await page.locator('button[type="submit"]').click();

  await expect(page).toHaveURL(/\/dashboard\/?$/);
}

test("Admin can access the Media Library", async ({ page }) => {
  await login(page);

  await page.getByRole("link", {
    name: "Media Library",
    exact: true,
  }).click();

  await expect(page).toHaveURL(/\/media-library\/?$/);

  await expect(
    page.getByRole("heading", {
      name: "Media Library",
      exact: true,
    })
  ).toBeVisible();
});

test("Admin can access media upload and search controls", async ({ page }) => {
  await login(page);

  await page.goto("/media-library");

  await expect(
    page.getByRole("button", { name: "Browse files" })
  ).toBeVisible();

  await expect(
    page.getByPlaceholder("Search by filename, alt text or tags...")
  ).toBeVisible();

  await expect(
    page.getByRole("button", { name: "Apply filters" })
  ).toBeVisible();

  await expect(
    page.getByRole("button", { name: "Clear filters" })
  ).toBeVisible();
});
