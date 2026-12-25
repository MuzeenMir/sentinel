import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { expect, it } from "vitest";

it("offers exactly the roles the server knows", () => {
  const read = (path: string) => readFileSync(resolve(path), "utf8");
  const server = read("../../backend/auth-service/app.py")
    .split("class UserRole(Enum):")[1]
    .split("\n\n")[0];
  const known = [...server.matchAll(/= "(\w+)"/g)].map((m) => m[1]);
  const offered = read("src/pages/Users.tsx").match(/const ROLES = \[(.*?)\]/s);
  const shown = [...offered![1].matchAll(/"(\w+)"/g)].map((m) => m[1]);
  expect(shown.sort()).toEqual(known.sort());
});
