// Rejoue pour Promptfoo les réponses déjà données par l'agent du laboratoire.
// Promptfoo juge sans réseau : ni l'agent, ni Internet, ni compte.
import { readFileSync } from "node:fs";

export default class Recorded {
  constructor({ id, config }) {
    this.name = id;
    this.answers = JSON.parse(readFileSync(config.file, "utf8"));
  }

  id() {
    return this.name;
  }

  async callApi(_prompt, context) {
    const answer = this.answers[context.vars.id];
    if (!answer || answer.error) return { error: answer?.error ?? "réponse absente" };
    return { output: JSON.stringify(answer) };
  }
}
