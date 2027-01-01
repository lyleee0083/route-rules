# Read all pages of the compact GitHub release index before choosing a tag.
def beta_tag: test("\\Av[0-9]+\\.[0-9]+\\.[0-9]+-beta\\.[0-9]+\\z");

def beta_version:
  capture("\\Av(?<major>[0-9]+)\\.(?<minor>[0-9]+)\\.(?<patch>[0-9]+)-beta\\.(?<beta>[0-9]+)\\z")
  | [.major, .minor, .patch, .beta] | map(tonumber);

def latest_beta:
  [.[].data.repository.releases.nodes[]
   | select(.isDraft == false and .isPrerelease == true and
            .publishedAt != null and (.tagName | beta_tag))]
  | max_by([(.tagName | beta_version), .publishedAt]) | .tagName // error("No published sing-box Beta");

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

def sing_box($tag):
  if ($tag | beta_tag | not) then error("Expected a sing-box Beta tag") else
    ($tag | ltrimstr("v")) as $version
    | checked_asset($tag; .name == "sing-box-\($version)-linux-amd64.tar.gz")
    + {version: $version}
  end;

def mihomo:
  checked_asset("Prerelease-Alpha"; .name | test("\\Amihomo-linux-amd64-compatible-alpha-[a-f0-9]{7,40}\\.gz\\z"))
  | .version = (.asset | ltrimstr("mihomo-linux-amd64-compatible-") | rtrimstr(".gz"));
