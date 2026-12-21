def save_models(self) -> Dict:
    """Save all trained models to disk"""
    saved = {}
    saved['network_anomaly'] = self.persistence.save_model('network_anomaly', {'trees': len(self.network_anomaly_detector.trees), 'sample_size': self.network_anomaly_detector.sample_size})
    saved['process_anomaly'] = self.persistence.save_model('process_anomaly', {'trees': len(self.process_anomaly_detector.trees), 'sample_size': self.process_anomaly_detector.sample_size})
    saved['behavior_model'] = self.persistence.save_model('behavior_model', {'W1': self.behavior_model.w1, 'b1': self.behavior_model.b1, 'W2': self.behavior_model.w2, 'b2': self.behavior_model.b2})
    saved['ensemble'] = self.persistence.save_model('ensemble', {'weights': self.ensemble.model_weights, 'performance': self.ensemble.model_performance})
    saved['ueba'] = self.persistence.save_model('ueba', {'baselines': self.ueba.user_baselines, 'peer_groups': self.ueba.peer_groups, 'risk_scores': self.ueba.user_risk_scores})
    return saved

def load_models(self) -> Dict:
    """Load trained models from disk"""
    loaded = {}
    nn_data = self.persistence.load_model('behavior_model')
    if nn_data:
        self.behavior_model.w1 = nn_data.get('W1', self.behavior_model.w1)
        self.behavior_model.b1 = nn_data.get('b1', self.behavior_model.b1)
        self.behavior_model.w2 = nn_data.get('W2', self.behavior_model.w2)
        self.behavior_model.b2 = nn_data.get('b2', self.behavior_model.b2)
        loaded['behavior_model'] = True
    ensemble_data = self.persistence.load_model('ensemble')
    if ensemble_data:
        self.ensemble.model_weights = ensemble_data.get('weights', self.ensemble.model_weights)
        self.ensemble.model_performance = ensemble_data.get('performance', self.ensemble.model_performance)
        loaded['ensemble'] = True
    ueba_data = self.persistence.load_model('ueba')
    if ueba_data:
        self.ueba.user_baselines = ueba_data.get('baselines', {})
        self.ueba.peer_groups = ueba_data.get('peer_groups', {})
        self.ueba.user_risk_scores = ueba_data.get('risk_scores', {})
        loaded['ueba'] = True
    return loaded
