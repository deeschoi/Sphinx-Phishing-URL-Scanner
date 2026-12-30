// Google's terms ask for this notice before anyone uses the service:
// https://developers.google.com/safe-browsing/terms
export function ReputationNotice() {
  return (
    <p className="reputation-notice">
      Sphinx may check links with Google Safe Browsing, URLhaus and domain registries. URLhaus
      receives the address without its query or fragment, so avoid pasting private links. These
      lists are not perfect: they can miss risky sites and flag safe ones.{" "}
      <a href="https://developers.google.com/safe-browsing/v4/advisory">
        Safe Browsing advisory provided by Google
      </a>
      .
    </p>
  );
}
