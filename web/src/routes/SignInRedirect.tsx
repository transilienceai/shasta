import { Navigate, useSearchParams } from "react-router-dom";

/** Preserves the ?after= query parameter when redirecting /signin to
 *  the new landing-page anchor. Without this, DeepLinkGate's after-
 *  auth destination is silently lost. */
export function SignInRedirect() {
  const [params] = useSearchParams();
  const after = params.get("after");
  const target = after ? `/?after=${encodeURIComponent(after)}#signin` : "/#signin";
  return <Navigate to={target} replace />;
}
