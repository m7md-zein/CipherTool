// Naive Bayes text classifier, trained in the browser
const LEVELS = ["Public", "Personal", "Confidential", "Secret"];

function tokenize(text) {
  return (
    text
      .toLowerCase()
      .replace(/[\w.+-]+@[\w-]+\.[\w.]+/g, " emailaddr ")
      .replace(/(?:\p{Nd}[ -]?){12,18}\p{Nd}/gu, " bignum ")
      .replace(/\p{Nd}+/gu, " num ")
      .match(/[\p{L}\p{M}]+/gu) || []
  );
}

class NaiveBayes {
  constructor(classes) {
    this.classes = classes;
    this.counts = classes.map(() => ({}));
    this.totals = classes.map(() => 0);
    this.docs = classes.map(() => 0);
    this.vocab = new Set();
    this.n = 0;
  }

  train(text, label) {
    const c = this.classes.indexOf(label);
    for (const w of tokenize(text)) {
      this.counts[c][w] = (this.counts[c][w] || 0) + 1;
      this.totals[c]++;
      this.vocab.add(w);
    }
    this.docs[c]++;
    this.n++;
  }

  predict(text) {
    const tokens = tokenize(text).filter((w) => this.vocab.has(w));
    const V = this.vocab.size;
    const logs = this.classes.map((_, c) => {
      let lp = Math.log(this.docs[c] / this.n);
      for (const w of tokens) lp += Math.log(((this.counts[c][w] || 0) + 1) / (this.totals[c] + V));
      return lp;
    });
    const max = Math.max(...logs);
    const exps = logs.map((l) => Math.exp(l - max));
    const sum = exps.reduce((a, b) => a + b, 0);
    const probs = exps.map((e) => e / sum);
    const index = probs.indexOf(Math.max(...probs));
    return { index, label: this.classes[index], probs, known: tokens.length };
  }
}

function trainModel(data = TRAIN_DATA) {
  const m = new NaiveBayes(LEVELS);
  data.forEach(([t, l]) => m.train(t, l));
  return m;
}

// leave-one-out cross-validation: train on all samples except one, test on it
function evaluateModel(data = TRAIN_DATA) {
  let correct = 0;
  const confusion = LEVELS.map(() => LEVELS.map(() => 0));
  data.forEach(([text, label], i) => {
    const m = trainModel(data.filter((_, j) => j !== i));
    const p = m.predict(text);
    confusion[LEVELS.indexOf(label)][p.index]++;
    if (p.label === label) correct++;
  });
  return { accuracy: correct / data.length, samples: data.length, confusion };
}

const MODEL = trainModel();