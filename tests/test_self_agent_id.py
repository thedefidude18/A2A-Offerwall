import unittest

from tracks_layer import ProviderUnavailable, SelfAgentIdAdapter


class SelfAgentIdAdapterTests(unittest.TestCase):
    def test_registration_requests_mainnet_session_and_qr(self):
        adapter = SelfAgentIdAdapter()
        calls = []

        def request(method, path, *, body=None, token=""):
            calls.append((method, path, body, token))
            if path == "/api/agent/register":
                return {"sessionToken": "secret-session", "qrUrl": "https://self.xyz/scan/abc", "agentAddress": "0xagent"}
            return {"qrDataUrl": "data:image/png;base64,abc"}

        adapter._request = request
        result = adapter.begin_verification(
            user_id="owner-1", human_address="0x1111111111111111111111111111111111111111", agent_name="Owner"
        )
        self.assertEqual(calls[0][2]["mode"], "linked")
        self.assertEqual(calls[0][2]["network"], "mainnet")
        self.assertEqual(calls[0][2]["humanAddress"], "0x1111111111111111111111111111111111111111")
        self.assertEqual(calls[1][3], "secret-session")
        self.assertEqual(result["qr_data_url"], "data:image/png;base64,abc")
        self.assertNotIn("secret-session", result["qr_url"])

    def test_verification_requires_verified_self_proof_on_celo_mainnet(self):
        adapter = SelfAgentIdAdapter()
        replies = iter([
            {"stage": "completed", "agentId": 42},
            {"agentId": 42, "chainId": 42220, "isVerified": True,
             "isProofFresh": True, "proofProvider": adapter.self_proof_provider,
             "proofExpiresAt": "2027-02-25T17:11:20.000Z", "agentAddress": "0xagent"},
        ])
        adapter._request = lambda *args, **kwargs: next(replies)
        result = adapter.verification_status(session_token="session")
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["agent_id"], "42")
        self.assertEqual(result["chain_id"], 42220)
        self.assertGreater(result["expires_at"], 0)

    def test_testnet_cannot_be_used_for_the_mainnet_scored_track(self):
        adapter = SelfAgentIdAdapter(network="testnet")
        self.assertFalse(adapter.available)
        with self.assertRaisesRegex(ProviderUnavailable, "configuration"):
            adapter.begin_verification(user_id="owner-1", human_address="0x1", agent_name="Owner")


if __name__ == "__main__":
    unittest.main()
