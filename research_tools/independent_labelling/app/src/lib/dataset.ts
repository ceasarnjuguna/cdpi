import rawDataset from '../data/cases.json';
import { canonicalJson, sha256Hex } from './canonical';
import type { Dataset } from './types';
import { datasetErrors } from './validation';

// The dataset is bundled statically; the app never fetches data at runtime.
export const DATASET = rawDataset as unknown as Dataset;

export async function verifyDataset(d: Dataset = DATASET): Promise<string[]> {
  const errors = datasetErrors(d);
  if (errors.length) return errors;
  const actual = await sha256Hex(canonicalJson({ dataset_version: d.dataset_version, cases: d.cases }));
  if (actual !== d.dataset_sha256) return ['dataset hash does not match its recorded value'];
  return [];
}
