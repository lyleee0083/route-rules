include "release";

def fixture($tag; $name):
  {tag_name: $tag, prerelease: true, draft: false,
   assets: [{name: $name, state: "uploaded", digest: ("sha256:" + "a" * 64)}]};
def fails(f): try (f | false) catch true;

fixture("Prerelease-Alpha"; "mihomo-linux-amd64-alpha-9417623.gz") as $mh
| ($mh | mihomo == {asset: "mihomo-linux-amd64-alpha-9417623.gz", version: "alpha-9417623", sha256: ("a" * 64)})
  and ($mh | .prerelease = false | fails(mihomo))
  and ($mh | .draft = true | fails(mihomo))
  and ($mh | .tag_name = "v1.19.35" | fails(mihomo))
  and ($mh | .assets += .assets | fails(mihomo))
  and ($mh | .assets[0].state = "new" | fails(mihomo))
  and ($mh | .assets[0].name = "mihomo-linux-amd64-compatible-alpha-9417623.gz" | fails(mihomo))
  and ($mh | .assets[0].name = "mihomo-linux-amd64-v3-alpha-9417623.gz" | fails(mihomo))
  and ($mh | .assets[0].name = "mihomo-linux-amd64-v1.19.35.gz" | fails(mihomo))
  and ($mh | .assets[0].digest = null | fails(mihomo))
  and ($mh | .assets[0].digest = ("sha256:" + "x" * 64) | fails(mihomo))
