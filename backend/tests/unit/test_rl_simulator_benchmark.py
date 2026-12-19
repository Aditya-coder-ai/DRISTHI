"""Fast deterministic unit and benchmark tests for DrishtiDeceptionEnv."""

import numpy as np

from rl_engine.schemas import DeceptionAction
from rl_engine.simulator import AttackerPersona, DrishtiDeceptionEnv
from scripts.train_rl_policy import train_linucb


def test_simulator_gym_contract_and_personas():
    env = DrishtiDeceptionEnv(seed=7)
    for persona in AttackerPersona:
        obs, info = env.reset(seed=100, options={"persona": persona})
        assert info["persona"] == persona.value
        assert env.observation_space.contains(obs)
        next_obs, reward, terminated, truncated, step_info = env.step(int(DeceptionAction.OBSERVE_PASSIVE))
        assert env.observation_space.contains(next_obs)
        assert isinstance(reward, float) and np.isfinite(reward)
        assert isinstance(terminated, bool)
        assert isinstance(truncated, bool)
        assert "reward_breakdown" in step_info
        assert isinstance(env.render(), str)


def test_cautious_apt_aborts_on_early_tarpit():
    env = DrishtiDeceptionEnv(seed=123)
    env.reset(seed=123, options={"persona": AttackerPersona.CAUTIOUS_APT})
    _, reward, terminated, _, info = env.step(int(DeceptionAction.APPLY_LIGHT_TARPIT))
    assert terminated is True
    assert info["abrupt_disconnect"] is True
    assert info["reward_breakdown"]["abrupt_disconnect_penalty"] < 0.0
    assert reward < 0.0


def test_trained_linucb_outperforms_random_baseline():
    policy, report = train_linucb(
        episodes=500,
        eval_episodes=150,
        seed=42,
        alpha=4.0,
        eval_alpha=0.0,
        serving_alpha=0.35,
        lambda_reg=1.0,
        policy_version="linucb-bench-test",
    )
    assert policy.total_updates > 0
    assert policy.alpha == 0.35
    assert policy.train_alpha == 4.0
    assert policy.eval_alpha == 0.0
    assert report["train_alpha"] == 4.0
    assert report["eval_alpha"] == 0.0
    assert report["serving_alpha"] == 0.35
    b = report["benchmarks"]
    assert {"random", "rule_baseline", "linucb"}.issubset(b.keys())
    assert b["linucb"]["mean_episode_reward"] > b["random"]["mean_episode_reward"]
    assert b["linucb"]["premature_disconnect_rate"] <= b["random"]["premature_disconnect_rate"]
    assert b["linucb"]["honeytoken_capture_rate"] > 0.0
    assert b["linucb"]["pivot_capture_rate"] > 0.0
