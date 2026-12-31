"""ESH 协议核心。

模块按密码学职责拆分：Shamir 运算、Pedersen/Schnorr 证明、时代状态、
认证加密历史、刷新消息和份额recovery_experiment。experimentscode只通过这些公开模块调用核心。
"""

