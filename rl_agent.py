
import json
import os
import random
from threading import Lock

# Q-learning parameters
ALPHA = 0.15
GAMMA = 0.90
EPSILON = 0.15

ACTIONS = ["LOW", "MEDIUM", "HIGH"]
Q_FILE = "q_table.json"

q_table = {}
q_lock = Lock()


def get_state(sensitivity, file_size, latency, cpu, threat):
    """Convert system measurements into a discrete RL state."""
    return (
        int(sensitivity),
        int(file_size),
        1 if latency < 100 else 2 if latency < 300 else 3,
        1 if cpu < 50 else 2 if cpu < 80 else 3,
        int(threat)
    )


def state_key(state):
    return ",".join(map(str, state))


def load_q_table():
    global q_table

    if os.path.exists(Q_FILE):
        try:
            with open(Q_FILE, "r", encoding="utf-8") as f:
                q_table = json.load(f)
        except (json.JSONDecodeError, OSError):
            q_table = {}


def save_q_table():
    temp_file = Q_FILE + ".tmp"

    with open(temp_file, "w", encoding="utf-8") as f:
        json.dump(q_table, f, indent=2)

    os.replace(temp_file, Q_FILE)


def get_q_values(state):
    key = state_key(state)

    if key not in q_table:
        q_table[key] = {action: 0.0 for action in ACTIONS}

    return q_table[key]


def choose_action(state):
    """Epsilon-greedy policy with a security floor."""
    with q_lock:
        values = get_q_values(state)

        # Sensitive or high-threat files must not use LOW.
        allowed = (
            ["MEDIUM", "HIGH"]
            if state[0] >= 3 or state[4] >= 3
            else ACTIONS
        )

        if random.random() < EPSILON:
            return random.choice(allowed)

        return max(allowed, key=lambda a: values[a])


def calculate_reward(level, encryption_seconds, sensitivity, threat):
    """
    Reward faster encryption while penalizing weak protection
    for sensitive or high-threat data.
    """
    reward = -10.0 * encryption_seconds

    if sensitivity >= 3 and level == "HIGH":
        reward += 5.0
    elif sensitivity >= 3 and level == "MEDIUM":
        reward -= 30.0
    elif sensitivity >= 3 and level == "LOW":
        reward -= 100.0

    if threat >= 3 and level == "HIGH":
        reward += 5.0
    elif threat >= 3 and level == "LOW":
        reward -= 100.0

    if sensitivity == 1 and threat == 1:
        if level == "LOW":
            reward += 2.0
        elif level == "HIGH":
            reward -= 1.0

    return reward


def update_q_table(state, action, reward, next_state=None):
    """Apply the Q-learning Bellman update."""
    with q_lock:
        current = get_q_values(state)
        old_value = current[action]

        future_value = 0.0
        if next_state is not None:
            future_value = max(get_q_values(next_state).values())

        current[action] = old_value + ALPHA * (
            reward + GAMMA * future_value - old_value
        )

        save_q_table()


load_q_table()
