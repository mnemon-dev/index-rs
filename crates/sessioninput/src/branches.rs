use std::collections::HashMap;

#[derive(Clone, Debug, Default)]
pub(crate) struct BranchNode {
    pub key: String,
    pub parent: String,
    pub user: bool,
    pub channel: bool,
    pub enabled: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct Assignment {
    pub idx: usize,
    pub owner: String,
    pub parent: String,
}

pub(crate) fn branches(
    base: &str,
    nodes: &[BranchNode],
    claude: bool,
) -> anyhow::Result<Option<Vec<Assignment>>> {
    let mut index: HashMap<&str, usize> = HashMap::with_capacity(nodes.len());
    for (i, n) in nodes.iter().enumerate() {
        if n.key.is_empty() {
            return Ok(None);
        }
        if index.insert(n.key.as_str(), i).is_some() {
            return Ok(None);
        }
    }
    let mut kids: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    let mut order: Vec<usize> = Vec::new();
    let mut fork = false;
    for (i, n) in nodes.iter().enumerate() {
        if let Some(&p) = index.get(n.parent.as_str()) {
            kids[p].push(i);
            fork = fork || kids[p].len() > 1;
        } else {
            order.push(i);
        }
    }
    if order.len() != 1 || !fork {
        return Ok(None);
    }
    let mut cursor = 0usize;
    while cursor < order.len() {
        let cur = order[cursor];
        order.extend_from_slice(&kids[cur]);
        cursor += 1;
    }
    if order.len() != nodes.len() {
        anyhow::bail!("cycle in session branches");
    }
    let mut weight = vec![0usize; nodes.len()];
    let mut channel = vec![0usize; nodes.len()];
    let mut max_idx = vec![0usize; nodes.len()];
    for &i in order.iter().rev() {
        max_idx[i] = i;
        if nodes[i].user {
            weight[i] += 1;
            if nodes[i].channel {
                channel[i] += 1;
            }
        }
        for &c in &kids[i] {
            weight[i] += weight[c];
            channel[i] += channel[c];
            if max_idx[c] > max_idx[i] {
                max_idx[i] = max_idx[c];
            }
        }
    }
    let mut owner = vec![String::new(); nodes.len()];
    owner[order[0]] = base.to_string();
    let mut parents: HashMap<String, String> = HashMap::new();
    let mut out = Vec::with_capacity(nodes.len());
    for &i in &order {
        let own = owner[i].clone();
        let par = parents.get(&own).cloned().unwrap_or_default();
        out.push(Assignment {
            idx: i,
            owner: own.clone(),
            parent: par,
        });
        let children = &kids[i];
        if own.is_empty() || children.is_empty() {
            continue;
        }
        let mut main = children.len() - 1;
        let mut keep_forks = true;
        if children.len() > 1 {
            if claude {
                let first = children[0];
                keep_forks = weight[first] > 3;
                if weight[first].saturating_sub(channel[first]) > 3 {
                    main = 0;
                } else {
                    let mut best = children[main];
                    for (j, &c) in children.iter().enumerate() {
                        if max_idx[c] > max_idx[best] {
                            best = c;
                            main = j;
                        }
                    }
                }
            } else {
                for j in (0..children.len()).rev() {
                    if nodes[children[j]].enabled {
                        main = j;
                        break;
                    }
                }
            }
        }
        for (j, &c) in children.iter().enumerate() {
            if j == main {
                owner[c] = own.clone();
            } else if keep_forks {
                let fork_owner = format!("{base}-{}", nodes[c].key);
                parents.insert(fork_owner.clone(), own.clone());
                owner[c] = fork_owner;
            }
        }
    }
    Ok(Some(out))
}
