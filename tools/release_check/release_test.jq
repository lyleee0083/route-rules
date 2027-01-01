include "release";

def page($nodes): {data: {repository: {releases: {nodes: $nodes}}}};
def node($tag; $date): {tagName: $tag, publishedAt: $date, isDraft: false, isPrerelease: true};
def fixture($tag; $name):
  {tag_name: $tag, prerelease: true, draft: false,
   assets: [{name: $name, state: "uploaded", digest: ("sha256:" + "a" * 64)}]};
def fails(f): try (f | false) catch true;

"v1.15.0-beta.4" as $beta
| [page([node("v1.15.0-alpha.5"; "2026-12-23"), node("v1.15.0"; "2026-12-24"),
         (node("v1.15.0-beta.5"; "2026-12-22") | .isDraft = true)]),
   page([node($beta; "2026-12-19"), node("v1.15.0-beta.3"; "2026-12-18"),
         node("v1.14.14-beta.1"; "2026-12-25")])] as $pages
| [page([node("v1.15.0-beta.9"; "2026-12-30"), node("v1.15.0-beta.10"; "2026-12-31"),
         node("v1.14.15-beta.1"; "2027-01-05")])] as $double_digit
| fixture($beta; "sing-box-1.15.0-beta.4-linux-amd64.tar.gz") as $sb
| fixture("Prerelease-Alpha"; "mihomo-linux-amd64-alpha-9417623.gz") as $mh
| ($pages | latest_beta == $beta)
  and ($double_digit | latest_beta == "v1.15.0-beta.10")
  and ($pages[:1] | fails(latest_beta))
  and ($sb | sing_box($beta) == {asset: .assets[0].name, version: "1.15.0-beta.4", sha256: ("a"*64)})
  and ($sb | fails(sing_box("v1.15.0-beta.3")))
  and ($sb | .prerelease = false | fails(sing_box($beta)))
  and ($sb | .assets[0].digest = null | fails(sing_box($beta)))
  and ($mh | mihomo.version == "alpha-9417623")
  and ($mh | .assets += .assets | fails(mihomo))
  and ($mh | .assets[0].name = "mihomo-linux-amd64-compatible-alpha-9417623.gz" | fails(mihomo))
  and ($mh | .assets[0].name = "mihomo-linux-amd64-v1.19.35.gz" | fails(mihomo))
  and ($mh | .assets[0].digest = ("sha256:" + "x"*64) | fails(mihomo))
