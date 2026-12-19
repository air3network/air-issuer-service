/**
 * Jest stand-in for '@mikro-orm/postgresql'.
 *
 * MikroORM v7 is ESM-only (it uses import.meta), which this CommonJS Jest
 * setup cannot load. Unit specs mock the EntityManager themselves; this shim
 * only provides what entity definitions and services import at module load.
 */
const chain: unknown = new Proxy(function () {}, {
  get: () => chain,
  apply: () => chain,
});

export const p = chain;

export const defineEntity = () => ({
  class: class {},
  setClass: () => undefined,
});

export function raw(sql: string) {
  return { __raw: sql };
}

export class EntityManager {}
export type FilterQuery<T> = Partial<T>;
export type FindOptions<T> = Partial<Record<keyof T, unknown>>;
