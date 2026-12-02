# Provenance of these fixtures

These files are a byte-for-byte copy of the shared hardware-fingerprint vectors of the Tamga SDK
family. They were produced by an independent generator (standard library only, no SDK code; it is
copied beside them in `generate/`), never by this SDK. Do not edit anything here except this file:
a case that cannot pass is reported by its name, not changed.

- Source: `docs/plans/2026-12-02-hardware-fingerprint/vectors/` in the `tamga-sdk` planning folder
  (local checkout `/Users/neco/Projects/tamga-sdk/docs/plans/2026-12-02-hardware-fingerprint/vectors/`).
- Copied: 2026-12-02, after `vectors/FROZEN` appeared.
- Scheme: `tamga-hw-v1` (the `FROZEN` file is copied too).
- `FROZEN` manifest hash: `manifest_sha256: f6796fb15f20ce90a210c60dac6cd85beb766f8637addca58ed27b48859423dd`
  (the sha256 of `MANIFEST.sha256`).
- Review recorded in `FROZEN`: M0-2 independent review, round 2, FREEZE-READY.
- Verified after copying, from this folder: `shasum -a 256 -c MANIFEST.sha256` reported all 130
  entries `OK`. Check again with `cd tests/fixtures/hardware && shasum -a 256 -c MANIFEST.sha256`.

`MANIFEST.sha256` (shasum format, paths relative to this folder) pins every file; its own hash is the
`manifest_sha256` above:

```text
a8dc758ba25f6fe6c44d3d3f053b9caaad886111edb46e29c2915f2ba6f2973c  README.md
1648dfaf371a6bed98246b8658f197829e500d8d464bf0f783e8b71c4a60b077  detector.json
2d0088f4830102da38f065e7759e989a49e50de0cde7480f0a0a251fa6ac6632  generate/detector_cases.py
b92cabe85e163eb93f20f7dd3bc732ba5cb3eb46fadb053dcf6883752f417587  generate/generate.py
5a3e07fd2c20dc79ab729dfee32550a01058d2ccb7f123e05d957877550de512  generate/linux_cases.py
3549a7ff719ec96f0e5bbe889b167f34710909c1a25d0f1e7b46f0be0f511a53  generate/linux_cases2.py
f0108eb080291a01674bc716e04aa00186476f212d0bf7041fef58485c3b1419  generate/linux_cases3.py
113d0a06dede0c3bd066346745decb89d0a48262b62de9baeb1cbfa3cdede821  generate/misc_cases.py
d592e6813f81b198bae343d25570f6d31562681ff5c77187c8c6ee4c3bf1d701  generate/raw_cases.py
eefd47c1f91cbdde792707d32060296cca10d927f384118b23be7b99a8814666  generate/ref.py
27ecd8a0c06d16f4a9f9f68cf7503e4f1baa30879c5cd8fba640543d98d7b56a  generate/smbios_cases.py
6c32478547203f098af52a2ce3519835a4e38468f8073faaf4186d0bbe12e530  generate/validate.py
dcad1f6d62fa69e25bece3b5706a18b623436d142f02b7b84dfdf0c086f12596  generate/windows_cases.py
53edd691a2dc06771ae6c7b19e6db47b1be1f71ec74f882543fd54f6575929fa  hardware-fingerprint.json
53afa90b9c437276aee2010215066e945bf8ae1ce1ac916198b64938101b0570  linux-tree/detect-all-sources-present.json
e1874aa8bf8cdd97601d5cb6dca40b3c6d136c96d3385611d088d0a11fb4204a  linux-tree/detect-invalid-inputs-with-readable-machine.json
8c4be3b0859a7249a3e63906d3f8b9f97bf8934972df8211d305064fbb0711c5  linux-tree/detect-invalid-namespace-on-unusable-machine.json
4f585bff66c23537406cd58db9c8a84bb3d130eab6de0699364bf14576614c2a  linux-tree/detect-machine-id-needs-opt-in.json
e3772ea2a3b77de300561131349a22650bc74ece6eeac779f12a521a18d8251b  linux-tree/detect-nothing-usable.json
3a91d9865e2cf1eb2b7fd27f0213f27bf9427ca27ea86dece47bea0f46881fde  linux-tree/detect-placeholder-machine-id.json
9f0c6aa648c544f32742782e0fa41d82fa61c341a3f5401ecd9205ad967d9704  linux-tree/detect-placeholder-moves-on.json
7a53c56d251f4dd32b53b2d01e5e976cfd52bdf4bcdc63657a2b69bc4d9c23cb  linux-tree/detect-vmware-user.json
75a4e7b80c825091c487e663e1d973979efd26809e23cd6ef2744d7cecf11568  linux-tree/disk-block-node-missing.json
9cf7e2da4dabb6e70ef8d7ffddc3006ce025127470a22eb66849870d700a89dc  linux-tree/disk-chain-31-dm-devices-is-32-steps.json
ad587f1a5dbc2af2155eb18cc6e6d3c9645023ad465080ff231e635ede001e5a  linux-tree/disk-chain-32-dm-devices-is-33-steps.json
bfa7edf1b17f9e93dc5c6a99f6666a6eaf39045034ede82815e804d196f434cd  linux-tree/disk-container-overlay.json
7226345225a83e989ab4e04331bda5b39df7c00e30e67b51567a6d316ccd51eb  linux-tree/disk-dm-device-with-unusual-name.json
02b572750f928cc29589f4d645f491e38e6d3b8089bf2ac5e51dc605543b01b2  linux-tree/disk-dm-slave-loop.json
7b35fa0b151cb61c59f145517765a6b493bfcac686a70f88ab89b1762a2e61a9  linux-tree/disk-dm-two-device-loop.json
5a1fdac1728bc220f38cfd098048c19a08356d0cff279744953a773762cf7715  linux-tree/disk-dm-without-slaves.json
a49768031f06b4f6a1f934143ff78621fc6334d13c129c231d101a7d8c0ca278  linux-tree/disk-dmcrypt-over-lvm.json
ca937cd8193e525ad4dc2b726f22bfe8995065e4f8325667597dfd2fad8b72c7  linux-tree/disk-lvm-multi-pv.json
f6ffe8de7e8737d6c0e6421a481d5a92f94f44c20d1a9f37b3f9979ace879943  linux-tree/disk-lvm-over-partition.json
186d85212d1be9cab0ca7ca3b566d9812ea293fe61f3dea9924a4474281cc135  linux-tree/disk-md-device-with-unusual-name.json
ffe4e17fd7051cdf4e8b8af79c0b6dda2fd51a54f13ce142e764f840e73b6b4c  linux-tree/disk-mmcblk-partition.json
9271d99292543612879e055bc9f0a27511f17b58318b0375e3a56305952fccdf  linux-tree/disk-mountinfo-missing.json
d62d9652b57772e67594d4623c296b0b7089ce3bc7d51d17e0a2434dbd583ef4  linux-tree/disk-mountinfo-no-root-line.json
0968221a1bd330c67683ba769c6e1601a1e64b504730ef9ec777bde8eff3f1b2  linux-tree/disk-nvme-neither.json
9d24479bb125c333dc69ff0aab921e8ee5227f6efb780ee90bee5b14c2ebed91  linux-tree/disk-nvme-no-udev.json
d1ad58f30eb003f36ebf6ce2efeee5f39221ef3b5547b73a5e480d57bd8bbf73  linux-tree/disk-nvme-sysfs-placeholder.json
641c4ee9c9edce6be2f975dd961600c2d6f60bdf2089ae2df915f45c454aa9b8  linux-tree/disk-nvme-udev-placeholder-sysfs-valid.json
223cc8d12457639392be76a4606b88e067ea4a394813b74834baf347a849ce31  linux-tree/disk-nvme-udev-wins.json
6c7d0510de002a62f0dd489df8f6e01b22eb7c9462035ce1a4fde702c1d6f18e  linux-tree/disk-nvme-udev-without-serial.json
74c50895b98976e121a4e8602143d7c8c3591774c9dba45e189593c695f92ff4  linux-tree/disk-partition-recognised-by-file-not-name.json
f637c998f219f2ec5132000e580ccfe9609f9726829385ca7dae194d3ca5744f  linux-tree/disk-plain-disk-named-like-dm.json
5efbdc5edcd3085619c77082810d049c925818a4c1b6b405c5b34bade8821b5d  linux-tree/disk-plain-disk-named-like-md.json
80c5f7aa29a31c2f4bb92673e2fdd0751704324e4b4fd57c8c59d5fa24c007d1  linux-tree/disk-plain-udev.json
602e3781e1d317e6fc36f3c1d41c787b1cc0283d4e5824541dfac39ad985f038  linux-tree/disk-raid1-bytewise-not-numeric.json
a28971138fb9ea7eedb639510202bae129536a37cd7462a6746ec6598c12ee0c  linux-tree/disk-raid1-two-slaves.json
1b5557ef0f70be1a29220e0b96f1f1aa9ac8b43ba35f4f01ce80087d8fe7575f  linux-tree/disk-root-line-last-wins.json
cf0c1b7a14a939135e8d5cfb0b03b90410030d90658a68a96061faf3821b4159  linux-tree/disk-scsi-serial-only.json
15522e67214703dfd2b50d7336b198b476ed72b98d8a609bdc9ca302027d6572  linux-tree/disk-short-beats-scsi.json
8c328071b41154a89f587aa22ba6945367b1996962368b60e52d45ade44c11e7  linux-tree/disk-udev-invalid-utf8-elsewhere-is-fine.json
5458d096e22b7f1286a3af5e611f6052b6f40f49d4c52b9ee1eac036a80856cc  linux-tree/disk-udev-lone-cr-is-not-a-line-end.json
644d8306aa1c37af912142af3268ef7903f1ea22b99380029ee60ccfae423737  linux-tree/disk-udev-non-ascii-elsewhere-is-fine.json
0a3def7acf70eeb5d9d5922e145e1eabb1e4beba280d608341402f70b4b536b5  linux-tree/disk-udev-non-ascii-short-falls-to-scsi.json
051558b054acd75087aae7c1f903344effe04fc838be837420e6333624826333  linux-tree/disk-udev-nul-in-serial.json
c36bb6f1d3ff2d600bce413c1a42d84b411d084817d504f909898462a62159e1  linux-tree/disk-udev-placeholder-only.json
e3090d70fef74cb4be996593e6ff25a6ebf92b31d006b9f4a9adf58f1a4b5254  linux-tree/disk-udev-short-placeholder-scsi-valid.json
31b3b5e1e57e1bd88a7a63792ed24a05242f02d7076b19843563c11fac805083  linux-tree/disk-udev-unicode-line-separator-is-not-a-line-end.json
5f7dbc2b503db65190a055656ac7ae38bc5a139b236ee668baf52b8228388915  linux-tree/disk-vmware-no-serial.json
08b5f7022479e75c4fecfaf64f48f7bcad7a430e2cc01dbb66de9fd3044afcad  linux-tree/disk-whole-disk-root.json
b81b01eb779650fdcfdfe8b616b070bbcb9d58381ba0130656005b28c2ec7266  linux-tree/disk-whole-mmcblk-disk.json
0d596587939f4550783152cf3806067799f612af730ed93d8f8b0f9ca7cf6d77  linux-tree/disk-whole-nvme-disk-name-ends-in-digit.json
95d57d68aa261c742c9e7a5ac6657338ba648a02a47c4451ce3825628f2c73a0  linux-tree/dmi-empty-directory.json
16484ba3664ac57720e8830703bb83ddcf61608db78eb651a1e560606b96d426  linux-tree/dmi-placeholders.json
c08dc6090d660bd19aca91d0af908252d87b01c9ef69d18bdb7496ba69cce209  linux-tree/dmi-readable.json
b6a0491629be32a9abfd85b115ec27ffd088cd1fa08b0fe459e8184468706d56  linux-tree/dmi-serial-board-only.json
3aa6e36f66681cad21db2a8a72a1e6137c54e48a03320f40c5001850068fc4f4  linux-tree/dmi-serial-control-char.json
dee7214908f7d12e67c9c2fa06342dfe07754517c72391cccb6017e80f0c320f  linux-tree/dmi-serial-falls-through-placeholder.json
b647878c075445fe3f680080a1558132f2ee07dcf295d99b721f490a79d12ac0  linux-tree/dmi-serial-mixed-reasons.json
af8d3e31ca0e270ef7a46c94dd4b1492fcfc66c6b82529ece18dbe4d3501f31a  linux-tree/dmi-serial-non-ascii-falls-through.json
3e29994a91e8fabd39167065263bc4163d7dbbe11e537c8b23f7c01e7ce62431  linux-tree/dmi-serial-nul-falls-through.json
6744fbc6f661bce33841f19f08dbd6d966f34c46488d7e4314bb275d0bb909c7  linux-tree/dmi-serial-product-wins.json
ec5ff09105d3c9a5bd315ac7da6451dad620826ad643b23813fced7e0b086700  linux-tree/dmi-uuid-all-ff.json
cde9e56dd72e4aedacdf2779af35e3d2eda1f5e55e6a4ea1d115c25b8b5edfc2  linux-tree/dmi-uuid-all-zero.json
bb0cbf2ee96c372c15edeb64dd706c8f23411c4c3c279b6e82d94e1d10bb4555  linux-tree/dmi-uuid-bom-prefixed-is-missing.json
8ece7f8317a55d8f8b3a1ae8e4de09686b94d97b730eef7c7d993f2106aa501b  linux-tree/dmi-uuid-malformed.json
bc6c23c185e90ec9ca30244bbaf13fc526f09175747e12b7e519814a139f358d  linux-tree/dmi-uuid-nearmiss-passes.json
af0f0b59010bfb2bda1918c1b575ccf171f86c909bae8b0b546e5574e5956199  linux-tree/dmi-uuid-non-ascii-digits-is-missing.json
59aed9e27dd6d951efb15c899ca8c4164aed5b8aa82a730588cb1240a60f7012  linux-tree/dmi-uuid-other-placeholder-sequence.json
8dca6f95c7da8aeb9500e8f11725b8eb255b020ade3a7eea4541eb339a7d9bb1  linux-tree/machine-id-all-f-uppercase.json
4410bd3cb924c6fba9983b318ccdd9a7565e23fa2bdafc597348ceb1116418fc  linux-tree/machine-id-all-zero.json
465a2bd0dc793eec06b051e7a5b68054f640c1c65f9d31d5d8b583a89e4304d8  linux-tree/machine-id-control-char.json
ddd3695977edbf337af81e7929df8c522940a38c626038f1421ca1aaf7598351  linux-tree/machine-id-crlf-and-padding.json
ad572e8e2ffdc22465e9561e592350c40f75b460e4fbcb0fd18e4881b553b302  linux-tree/machine-id-dbus-fallback.json
133aed4206812d34706520df1e8d0377b3668a0d754a7c90ef2ca79fab1c83a6  linux-tree/machine-id-empty-only.json
ba58d0b88e1ae9e4c03b487cef5aed9ffec0bc7a8b01644e3c71c7fde54cb53f  linux-tree/machine-id-etc-empty-dbus-valid.json
1f4dd3db9267a6af2c1ea6e8228f759a44baaa9815d0794843eb925fb66b9ba8  linux-tree/machine-id-etc-placeholder-dbus-valid.json
331b245d8dc0de6538e9019f49e1086aaedaf306dc90846d86d4e7a29b1d9679  linux-tree/machine-id-etc-wins.json
e48ee3667ebb127088e02c25981b71dfc52a897cd8ec242d7898ef3ca4a0abd0  linux-tree/machine-id-first-file-bytes-bad-falls-through.json
b335448dfb94cabdb2ca95e7dd32fb094e1779b341dfbb47d95e430927b18cb5  linux-tree/machine-id-ideographic-space.json
353afc616dc02aa5bdfff01c02bc3565af2554ae9af162a2239e2f8c2b3a712f  linux-tree/machine-id-invalid-utf8.json
4994c2bd3374f6bbb3fc2c41add34a9ef08a93a16a89c9f5b2329dd62e9c66fb  linux-tree/machine-id-nbsp-edges-not-trimmed.json
4ba69a107e181a2d2f40437c8e0fa9f346c2152dc68a74cfe73dcbfac180b129  linux-tree/machine-id-none.json
01acb376015b749499907fd0d7d1b27d939b4863390767c24f2cd4397eda73ad  linux-tree/machine-id-nul-inside.json
3195aeda1e42bad42b21c81b950a863038ce437268a3a9c62ac3f1323f9c76d6  linux-tree/machine-id-nul-trailing.json
d750156864e620d48016b28ceb7d8358f4db4b0b0e25c23558a525e282179775  linux-tree/machine-id-padded.json
18e990db52fccbfdb6e41916935544bf8553db92dcf4f6c8bd93284271785cb0  linux-tree/machine-id-uppercase-i-ascii-fold.json
f2cc4152e1f4f68a6fdf28f63afcee6f37c51be8dad5cad14aff74d761fcc94c  linux-tree/machine-id-utf8-bom.json
f101d46fe035bce4027e7f75db38b5686e9f23f098dd29abbc2ba8b16dc20c2b  linux-tree/nics-addr-assign-type.json
48f37c93e8e506cb897e5714174ed9817c62ed19598fd558263df69e6ec75a11  linux-tree/nics-address-without-newline-and-padded.json
ed4f8f61b0aa2b187614b8fb6852600c38803c9d71693d396fb37605aab74077  linux-tree/nics-all-zero-only.json
b3085fd49643374a65af04f9b61c673bb2bc0274339c5d7d97387ed3908f01f6  linux-tree/nics-bytewise-eno-before-enp.json
26eec73c063054f65c8039bed232c73d81c5589ec736d7eaa0d79b477f180a70  linux-tree/nics-bytewise-eth10-before-eth2.json
0078a02c2f08eada53742456ec0aeafb817c37176ce984afddbf42ade316b2ab  linux-tree/nics-bytewise-uppercase-first.json
5745c0dc295c9e3f7bebf0f12d4328f18859c5f0e312fdc5239cc8861976810c  linux-tree/nics-ethernet-before-wifi.json
949743ee5611da9ef4d16060c117fab05b2cdf62f0996b02ebcdb64988ce7aae  linux-tree/nics-lo-excluded-by-name.json
cb6719dd69b73548cb463ed376584bd838bba9c2a0337194fcafa0d8ab297e20  linux-tree/nics-malformed-address.json
64e73edace23ba4f5a3c90456a8bc61ffdb5f08611cb355e1c194bb91edaf0d1  linux-tree/nics-missing-addr-assign-type.json
7fa196f10104fc3c1e32c5d1f2944d68f7965d9c50292fa5fbb5a9269b9ce509  linux-tree/nics-missing-subsystem-link.json
51a57aec3a75bc465569efc7c47758118aa0ca58fad661f053689b616aaa6e6f  linux-tree/nics-no-net-directory.json
5d48cbb9f68312c057fba0db41f030d8c025473e18c01476bf43e0ea8c46dae5  linux-tree/nics-only-virtual.json
62b6f35491499ac744fb95adf720cbbe0246adb2a601cd21d37931a0b20896be  linux-tree/nics-usb-excluded.json
fdad36abe0560bccf4b3c29a9d908d6a4ba0d3371f336ba89dd89ea7275d3012  linux-tree/nics-virtio-subsystem.json
dc2ed09f4da7462d5c429a6c327e503a918bd86279383ba53de55176c12d6ac9  linux-tree/nics-virtual-excluded.json
29d2668071815f060763a3bc071c472147a8ce52f631e9be55f4575b4121013c  linux-tree/nics-zero-and-broadcast-skipped.json
669b113686567285bd46f2832b4312858b5e80bb233b299dcdb674528f2b1014  linux-tree/nvme-controller-from-name-not-parent-directory.json
6a77e922a1003fd7370532229311737f97b94a2b4b2f7d939bcb9c834bcd0848  linux-tree/nvme-multipath-hidden-name-is-missing.json
60e981bcbc7253831ab2fd06a859e41997dda874c84f8f2952b87f9d52018904  linux-tree/nvme-multipath-hidden-name-partition-is-missing.json
17302921ab30a458f49b11a5fa35a18b8bb3d3ebdc878bdb66301ce6816ebb66  linux-tree/nvme-non-nvme-name-never-reads-nvme-class.json
18788aca3ef33c562fca69493ad3204fe797380ce22d1674dcf3761266aad2d3  linux-tree/nvme-partition-of-two-digit-controller.json
ac90d810f3bafc3a7d0f3d3c909a6027e3528758445c9953f9736ce864edca9a  linux-tree/nvme-two-digit-controller-number.json
abca6cd0bdb596dbd15e5c65e3b1cff5d0aaea3a8b379d24cd86fc3d42d5a215  linux-udev.json
9e01b310f3741269a324887c98d6931295004949c43b1c99b189915c5761a4f0  metadata.json
90f316369f40e63a1d92e86baf33b74274c6f43c5135ac4db08c6545945c09b2  normalise.json
3c379d9c1856fb0ec24f041266e82a67cc42bdbb66db8b1695fc78b5c8d4b11c  placeholders.json
ebfb0aad5cc3b286b8faeac547bbf5d5910699a646c1d6d6041bddd1704f66ac  smbios-raw.json
ba46cb0cf8edbe64d7f122a8681506402c53adeff926afbb9b30908eabfad7ac  smbios.json
8208535b7c27d6c086ceb0869b4a3924f45bac932ebe45306fb65805ae3b3e16  windows-buffers.json
```

## How this repo uses them

`tests/test_hardware_vectors.py` iterates every file (`smbios`, `smbios-raw`, `linux-udev`,
`linux-tree/`, `placeholders`, `normalise`, `hardware-fingerprint`, `metadata`, `detector`,
`windows-buffers`) and asserts each file's case count. Nothing is named inline.

- `linux-tree/*.json` manifests are materialised into a temporary directory. They need symlinks and
  `:` in file names, so a Windows runner skips that one test; the Linux reader is not used there.
  Every other vector file runs on every OS.
- Every case is expressible in Python's types (a pin accepts a label string or a `Source`), so none is
  skipped.
- `generate/` is the contract's own generator (not this repo's code), pinned by the manifest, so
  `pyproject.toml` excludes that one folder from ruff (lint and format); nothing else is excluded.
  `tests/test_hardware_vectors.py` re-verifies the manifest hashes on every run.
