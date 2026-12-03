# Model evaluation

The release uses a 500-tree Random Forest trained on the workspace copy of
`dataset/drebin.csv`. The CSV has 7,254 labeled rows and 215 input columns.
Its only metadata column is the binary label. It contains no family, package
ID, sample hash, or collection date, so a family or time holdout cannot be
constructed. The archive excludes the dataset. Use the CSV with the SHA-256 in
the [evaluation report](../model/grouped_evaluation.json) to reproduce these
numbers. The local CSV's exact upstream derivation is undocumented.

Identical normalized vectors form one group, including profiles with mixed
labels. Seed 42 splits groups approximately 70/15/15, stratifying by whether
the group contains benign labels, malicious labels, or both. Each profile goes
to exactly one partition. Training uses all training rows. Validation selects the
threshold by maximizing F1 across 0.01–0.99, preferring the higher threshold
on a tie. The held-out test set is evaluated once at that threshold.

| Split | Rows | Benign | Malicious | Unique profiles |
| --- | ---: | ---: | ---: | ---: |
| Train | 5,105 | 1,198 | 3,907 | 2,187 |
| Validation | 955 | 250 | 705 | 469 |
| Test | 1,194 | 246 | 948 | 469 |

Identical profile overlap is **0** for train/validation, train/test and
validation/test. The selected threshold is **0.60**, with validation F1
**0.9792**.

| Held-out test metric | Result |
| --- | ---: |
| Accuracy | 97.24% |
| Precision | 98.72% |
| Recall | 97.78% |
| F1 | 98.25% |
| ROC-AUC | 99.47% |
| False-positive rate | 4.88% |
| False-negative rate | 2.22% |

Confusion matrix with actual classes as rows and predicted classes as columns,
ordered benign then malicious.

| Actual / predicted | Benign | Malicious |
| --- | ---: | ---: |
| Benign | 234 | 12 |
| Malicious | 21 | 927 |

The earlier row split reported 97.25% accuracy and 99.64% ROC-AUC. The prior
review found 698 of its 1,089 test vectors in the training set. Those historical
figures predate the grouped evaluation.

## Reproduce

```sh
python -m pip install -r requirements.txt
python train_model.py --dataset dataset/drebin.csv
python -m pytest -q
```

Run training before starting the app so it loads the current bundle. Evaluation
used Python 3.12.10, scikit-learn 1.7.2, joblib 1.6.0, NumPy 2.2.6, pandas 2.3.3
and SciPy 1.15.3. The release audit identifies the serialized model, feature
names and threshold by the bundle's SHA-256. The full digest, dataset digest and
unrounded metrics are in the [evaluation report](../model/grouped_evaluation.json).

The test metrics measure performance on the supplied feature table. Runtime
extracts manifest permissions, intent actions and DEX references. It has
partial overlap with the dataset's feature extractor. The [benign APK
fixture](../tests/fixtures/README.md) exercises parsing through prediction and
the HTTP download decision. It parsed one DEX, matched two features, and scored 6.66% against the 60% threshold. The server allowed the download. These
experiments do not measure detection of unseen families, newer APKs,
adversarial transformations or phishing websites.
