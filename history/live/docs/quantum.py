"""Finite-memory link simulation. A, B and messenger M occupy bits 2,1,0.

Original concept and project: Francisco Angulo de Lafuente (Agnuxo).
Conditional density operators are normalized given that the carrier arrived.
Erasure is a separate classical event, never replaced with a measured bit.
"""
from functools import reduce
import numpy as np

I, X, Z = np.eye(2), np.array([[0., 1.], [1., 0.]]), np.diag([1., -1.])
H = (X + Z) / np.sqrt(2)
P = [np.diag([1., 0.]), np.diag([0., 1.])]
tensor = lambda *ops: reduce(np.kron, ops)
GATES = {'X': X, 'Z': Z}
AM = tensor(P[0], I, I) + tensor(P[1], I, X)
MB = {k: tensor(I, I, P[0]) + tensor(I, g, P[1]) for k, g in GATES.items()}
ZA, ZM = tensor(Z, I, I), tensor(I, I, Z)


def require(ok, msg):
    if not ok:
        raise AssertionError(msg)


def apply(rho, gate):
    return gate @ rho @ gate.conj().T


def reduced(rho, keep):
    """Trace out unspecified wires, keeping the original bit order."""
    n = rho.shape[0].bit_length() - 1
    if tuple(sorted(set(keep))) != tuple(keep) or not set(keep) <= set(range(n)):
        raise ValueError('keep must be a sorted subset')
    a = rho.reshape([2] * (2*n))
    for i in reversed(range(n)):
        if i not in keep:
            a = a.trace(axis1=i, axis2=i+n)
            n -= 1
    return a.reshape(2**n, 2**n)


def distance(left, right):
    """Trace distance for equal-size density matrices."""
    return float(np.abs(np.linalg.eigvalsh(left - right)).sum() / 2)


def validate(rho, tol):
    require(np.isfinite(rho).all() and abs(np.trace(rho)-1) <= tol, 'normalization')
    require(np.max(np.abs(rho-rho.conj().T)) <= tol, 'not Hermitian')
    require(np.linalg.eigvalsh(rho).min() >= -tol, 'negative eigenvalue')


def initial(arm, c, mode):
    if arm not in ('phase', 'logical') or c not in (0, 1):
        raise ValueError('arm and bit required')
    v = np.zeros(4, complex)
    bit = c if arm == 'logical' else 0
    v[bit], v[3 ^ bit] = 1, (-1)**(c if arm == 'phase' else 0)
    ab = np.outer(v, v.conj()) / 2
    if mode in ('independent', 'independent_bus'):
        ab = np.eye(4, dtype=complex) / 4
    if mode == 'dephased':
        ab = np.diag(ab.diagonal())
    return tensor(ab, P[0])


def leg(rho, noise, classical):
    p, d, _, _ = noise
    if classical:
        rho = (rho + apply(rho, ZM)) / 2
    rho = (1-p)*rho + p*tensor(reduced(rho, (0, 1)), I/2)
    return (1-d)*rho + d*apply(rho, ZA)


def evolve(arm, c, mode, schedules, noise, tol=1e-10):
    """Return conditional joint state, per-leg local views and delivery probability."""
    if len(noise) != 4 or not all(0 <= x <= 1 for x in noise):
        raise ValueError('noise probabilities out of range')
    rho = initial(arm, c, mode)
    validate(rho, tol)
    views = []
    if mode == 'direct_z':
        rho = apply(rho, ZA)
    if mode == 'idle6':
        for _ in range(6):
            rho = (1-noise[1])*rho + noise[1]*apply(rho, ZA)
    for symbol in schedules[mode]:
        for op in (AM, MB[symbol]):
            rho = leg(apply(rho, op), noise, mode == 'classical_bus')
            validate(rho, tol)
            views.append({k: reduced(rho, v) for k, v in
                          [('M', (2,)), ('BM', (1, 2)), ('AM', (0, 2))]})
        rho = apply(rho, AM)
    validate(rho, tol)
    if not any(noise):
        require(distance(reduced(rho, (2,)), P[0]) < tol, 'unclean messenger')
    return rho, views, (1-noise[2])**len(views)


def measure(rho, basis, error=0.0):
    """Route 1. Rotate all three wires as needed and sum over M."""
    if basis not in ('X', 'Z') or not 0 <= error <= 1:
        raise ValueError('invalid measurement')
    state = apply(rho, tensor(H, H, I)) if basis == 'X' else rho
    born = np.diag(state).real.reshape(4, 2).sum(axis=1)
    flip = (1-error)*I + error*X
    return tensor(flip, flip) @ born


def terminal(ab, basis, error):
    """Route 2. State-only readout by noisy two-qubit POVM. No route labels."""
    obs = (1-2*error)*GATES[basis]
    effects = [(I + sign*obs)/2 for sign in (1, -1)]
    return np.array([np.trace(ab @ np.kron(a, b)).real for a in effects for b in effects])


def sample(prob, delivery, n, generator):
    """0..3 = AB in big-endian order, 4 = erasure. Draw both streams even on loss."""
    if not 0 <= delivery <= 1 or len(prob) != 4 or min(prob) < -1e-10 or abs(sum(prob)-1) > 1e-10:
        raise ValueError('invalid measurement distribution')
    p = np.clip(prob, 0, 1)
    edges = np.cumsum(p / p.sum())[:3]
    x = np.searchsorted(edges, generator.random(n), side='right').astype('u1')
    x[generator.random(n) >= delivery] = 4
    return x


def parity(outcomes):
    """Decoder with access to measurement outcomes only. Never infer missing data."""
    x = np.asarray(outcomes)
    if x.dtype.kind not in 'ui' or np.any((x < 0) | (x > 3)):
        raise ValueError('missing or invalid outcome')
    return (x // 2) ^ (x % 2)


def pure_reference(arm, c, word):
    """Independent computational-basis path sum. Does not use density-matrix gates."""
    v = np.zeros(8, complex)
    for a in (0, 1):
        b = a ^ (c if arm == 'logical' else 0)
        sign = -1 if arm == 'phase' and c and a else 1
        for g in word:
            if a and g == 'X':
                b ^= 1
            if a and b and g == 'Z':
                sign *= -1
        v[4*a+2*b] += sign / np.sqrt(2)
    return np.outer(v, v.conj())


def qasm(arm, c, mode, word, basis):
    """OpenQASM 2.0 coherent representatives. Barriers mark transfers, not physical links."""
    if mode in ('independent', 'independent_bus', 'classical_bus', 'dephased'):
        raise ValueError('mixed controls are specified by channels in Python')
    lines = ['OPENQASM 2.0;', 'include "qelib1.inc";', 'qreg q[3];', 'creg out[2];',
             '// q[0]=A, q[1]=B, q[2]=M. Interpret out[0] first.', 'h q[0];', 'cx q[0],q[1];']
    if c:
        lines.append('z q[0];' if arm == 'phase' else 'x q[1];')
    if mode == 'direct_z':
        lines.append('z q[0];')
    if mode == 'idle6':
        lines.append('// Six ideal memory steps, no carrier')
    for g in word:
        lines += ['cx q[0],q[2];', 'barrier q; // outbound',
                  'c'+g.lower()+' q[2],q[1];', 'barrier q; // return', 'cx q[0],q[2];']
    if basis == 'X':
        lines += ['h q[0];', 'h q[1];']
    return '\n'.join(lines + ['measure q[0] -> out[0];', 'measure q[1] -> out[1];', ''])

