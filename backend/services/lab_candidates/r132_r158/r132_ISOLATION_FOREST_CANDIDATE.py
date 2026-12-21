class IsolationForest:
    """Simple Isolation Forest for anomaly detection"""

    def __init__(self, n_trees: int=100, sample_size: int=256):
        self.n_trees = n_trees
        self.sample_size = sample_size
        self.trees: List[Dict] = []
        self.trained = False

    def _build_tree(self, data: List[List[float]], height: int=0, max_height: int=10) -> Dict:
        """Build an isolation tree"""
        if height >= max_height or len(data) <= 1:
            return {'type': 'leaf', 'size': len(data)}
        n_features = len(data[0])
        split_feature = random.randint(0, n_features - 1)
        feature_values = [x[split_feature] for x in data]
        min_val, max_val = (min(feature_values), max(feature_values))
        if min_val == max_val:
            return {'type': 'leaf', 'size': len(data)}
        split_value = random.uniform(min_val, max_val)
        left_data = [x for x in data if x[split_feature] < split_value]
        right_data = [x for x in data if x[split_feature] >= split_value]
        return {'type': 'node', 'feature': split_feature, 'split': split_value, 'left': self._build_tree(left_data, height + 1, max_height), 'right': self._build_tree(right_data, height + 1, max_height)}

    def fit(self, data: List[List[float]]):
        if not data:
            raise ValueError('empty training population')
        width = len(data[0])
        if width == 0:
            raise ValueError('empty feature vector')
        for row in data:
            if len(row) != width:
                raise ValueError('inconsistent dimensions')
            for value in row:
                if not isinstance(value, (int, float)):
                    raise ValueError('nonnumeric feature')
                if isinstance(value, bool):
                    raise ValueError('boolean feature')
                if not math.isfinite(value):
                    raise ValueError('nonfinite feature')
        if self.n_trees <= 0 or self.sample_size < 2:
            raise ValueError('invalid forest configuration')
        if len(data) < 2:
            raise ValueError('insufficient training samples')
        staged = IsolationForest(n_trees=self.n_trees, sample_size=self.sample_size)
        staged._native_fit(data)
        if not staged.trained:
            raise RuntimeError('incomplete training')
        if len(staged.trees) != self.n_trees:
            raise RuntimeError('incomplete forest')
        for row in data[:4]:
            score = staged.score(row)
            if not math.isfinite(score) or not 0 <= score <= 1:
                raise RuntimeError('invalid staged score')
        self.trees = staged.trees
        self.trained = True

    def _path_length(self, x: List[float], tree: Dict, current_depth: int=0) -> float:
        """Calculate path length for a sample"""
        if tree['type'] == 'leaf':
            size = tree['size']
            if size <= 1:
                return current_depth
            c = 2 * (math.log(size - 1) + 0.5772156649) - 2 * (size - 1) / size
            return current_depth + c
        if x[tree['feature']] < tree['split']:
            return self._path_length(x, tree['left'], current_depth + 1)
        else:
            return self._path_length(x, tree['right'], current_depth + 1)

    def score(self, x: List[float]) -> float:
        """Calculate anomaly score (0-1, higher = more anomalous)"""
        if not self.trained:
            return 0.5
        avg_path = sum((self._path_length(x, tree) for tree in self.trees)) / len(self.trees)
        c = 2 * (math.log(self.sample_size - 1) + 0.5772156649) - 2 * (self.sample_size - 1) / self.sample_size
        score = 2 ** (-avg_path / c)
        return min(1.0, max(0.0, score))

    def _native_fit(self, data: List[List[float]]):
        """Train the isolation forest"""
        max_height = int(math.ceil(math.log2(self.sample_size)))
        for _ in range(self.n_trees):
            sample = random.sample(data, min(self.sample_size, len(data)))
            tree = self._build_tree(sample, max_height=max_height)
            self.trees.append(tree)
        self.trained = True
