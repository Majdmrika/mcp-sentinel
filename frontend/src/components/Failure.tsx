import { Component, type ReactNode } from "react";

import { Page, Problem } from "./layout";

/** Une page qui échoue ne fait pas disparaître le menu, et son échec se voit. */
export class Failure extends Component<{ children: ReactNode }, { failed: boolean }> {
  override state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  override render() {
    if (!this.state.failed) return this.props.children;
    return (
      <Page title="Page indisponible">
        <Problem
          error={{ message: "Cette page n'a pas pu s'afficher." }}
          retry={() => window.location.reload()}
        />
      </Page>
    );
  }
}
