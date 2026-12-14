- Each hook of each tenant has a circuit breaker. After 5 failures in a row, the
  breaker opens. For 30 seconds, OathID then applies the failure policy of the hook
  (`fail_closed` or `fail_open`) immediately, without a call. Then one trial call goes
  to the hook, and a success closes the breaker. Thus a hook that is slow or does not
  operate does not make each flow and each token request slow. The metric
  `oathid_hook_breaker_state` gives the state of each breaker, by hook and tenant ID.
