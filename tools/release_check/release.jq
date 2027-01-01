# Verify and select the standard Linux AMD64 Mihomo Alpha release asset.
def checked_asset($tag; matches):
  if .tag_name != $tag or .draft != false or .prerelease != true then
    error("Expected published prerelease " + $tag)
  else
    [.assets[] | select(matches)]
    | if length != 1 then error("Expected one matching asset for " + $tag) else .[0] end
    | if .state != "uploaded" or (.digest | test("\\Asha256:[a-f0-9]{64}\\z") | not)
      then error("Missing upload or invalid SHA-256 for " + .name)
      else {asset: .name, sha256: (.digest | ltrimstr("sha256:"))} end
  end;

def mihomo:
  checked_asset("Prerelease-Alpha"; .name | test("\\Amihomo-linux-amd64-alpha-[a-f0-9]{7,40}\\.gz\\z"))
  | .version = (.asset | ltrimstr("mihomo-linux-amd64-") | rtrimstr(".gz"));
