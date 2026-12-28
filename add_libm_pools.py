#!/usr/bin/env python3
# Insert the 20H392 Libm literal-pool rows (xiahaor 0025, rebased) into UniXNU XnuPrelink emit_prelink.py
import sys

ROWS = "    # The 20H392 kernelcache ships a newer Libm whose tables carry records the\n    # pools above do not cover; each row pins 32 bytes of table data that\n    # decodes as an out-of-range PC-relative reference (sagit, 16.7.16).\n    ('485f9df0a754003d000000c746f209bf', 32, '9f80db512a75f52d45f543d3797505a4681d4b056df7b278a722a31ecec940e5'),\n    ('485f9df0a754003d000000c746f209bf', 32, 'b7ea061e72f3f006c32149fad5800257879258fea4f81f311a6855227d722ef6'),\n    ('485f9df0a754003d000000e4e436e83e', 32, '5b15b3028bdd8adb66b2443e53b178505f556dfdf20a152c1be7744968a80f0b'),\n    ('485f9df0a754003d0000006f6c24cfbe', 32, '98ab807f122d5bd22fef71debb6c988e19618826cf4917093d8a06ebcad576fc'),\n    ('1259567041c57ebb00000060adbe6bbd', 32, '2337c9036dab62fc2a388922cff050736c5745fb0e3099107c9797f323fa855e'),\n    ('1259567041c57ebb00000060adbe6bbd', 32, 'abb5fccfaf179aa84fd7f4114b53b957e9ceff1f720d15cc95c9a6aafc189690'),\n    ('1259567041c57ebb0000007f4a05413d', 32, '33ba144dfe14c93abba07abd835dfef14ac00d64ec4959b17fb614b5eacc0336'),\n    ('b54eb2b70000007e449695b938de6133', 32, '50975510801ea7597f7be3fa8ad15af3b699ac9e73ab8fcf085509cf91b47cf2'),\n    ('b54eb2b70000000377d3843990433c99', 32, 'b2dbdbfc32c2f59e1c433eb2868d694c444dc6170a9e06ecabfd6693383de826'),\n    ('130c549603bc20c05b3a9eb49af02ec0', 32, '95b03ae34b5d322050846deeaf6706b6f9c0903bfdb6970f25f97ea1a7a812b1'),\n    ('5b3a9eb49af02ec0378c6cde5a6f2dc0', 32, 'e3f42bac3ac9861098b82529e3a811bfce45407916deb354698703f4f6bb78f4'),\n    ('2c34999489bc243fd521974e369c4d3f', 32, '7164aa9095842f2d3b5d771e5410c8cc8cc9c34b5d8baeace4d812e6072b6d1b'),\n    ('ed4f3636de0750b98588083c8931ad31', 32, '40e01a2342afad1202da6cc9ad8bf5fd4e27be9489a95487eb1c4a113839c899'),\n    ('dbc0dd34f5d1a73a00000075c29f623c', 32, '5038da54d2e109efc52007e7a29af840f2fa0f15137f8bbedd3aa6e9e99ea32a'),\n    ('29b60ddc4d53ef390000007041c57ebb', 32, 'b17c16c092c161937cbb634d6386caae9d17d7755ff6d05a5d956212a56f35b9'),\n    ('de6133b54e923fb800000091650537ba', 32, '172e0e9b37f21811c59ca4fc0ff13d150d6a7ebbe8f13cdd8f71e99524f01eca'),\n    ('de6133b54e923fb8000000de34f5213a', 32, '8b0997a62f992634844733feeadbe7d2ee018a8fc0d485f8fb09a63c7fe8c36e'),\n    ('de6133b54e923fb8000000dc4d53ef39', 32, '918a5648673a82a390ef4d9e4223b4c59841c6b5e65b0f5840d8907c3be62b97'),\n    ('526cdb37000000dc4d53ef39728827b3', 32, 'd3cfef8150aa89d029e5304ab15d56848648366910838a1e670a33d3b4911ecb'),\n    ('526cdb370000007e449695b938de6133', 32, 'c0fccbb25e613c36f19c169e478d2cf1ba7d16cebe76b1f782b2ee568bd88408'),\n    ('a97582b783c8c96d305fe43f3f71f8e4', 32, '2782cf1beea5a8af1a58a4ce429c420f522c4d4e656306bc5b1e117fe5029a88'),\n"

ANCHOR = "    ('9b1a86a049faa8bd053f4e7b9dee213e', 56, 'e874aeba59eebdebdf68d18b1196d1ca6aeee12b110985a856f8fe404e0c76ee'),\n"

def main(path):
    t = open(path).read()
    if "newer Libm whose tables" in t:
        print("libm pools already present")
        return
    if ANCHOR not in t:
        raise SystemExit("libm anchor not found")
    t = t.replace(ANCHOR, ANCHOR + ROWS, 1)
    open(path, "w").write(t)
    print("inserted libm pool rows:", len(ROWS.splitlines()))

if __name__ == "__main__":
    main(sys.argv[1])
