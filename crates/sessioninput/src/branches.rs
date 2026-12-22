use std::collections::HashMap;

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BranchNode<'a> {
    pub key: &'a str,
    pub parent: &'a str,
    pub user: bool,
    pub channel: bool,
    pub enabled: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct OwnerSpec {
    pub owner: String,
    pub parent: String,
}

#[derive(Clone, Debug)]
pub(crate) struct BranchPlan {
    /// Index 0 is unowned (""); index 1 is `base`; indices 2.. are forks.
    pub owners: Vec<OwnerSpec>,
    /// Pairs of `(node_idx, owner_spec_idx)` in topological BFS order.
    pub assignments: Vec<(usize, u32)>,
}

pub(crate) fn branches<'a>(
    base: &str,
    nodes: &[BranchNode<'a>],
    claude: bool,
) -> anyhow::Result<Option<BranchPlan>> {
    let mut index: HashMap<&'a str, usize> = HashMap::with_capacity(nodes.len());
    for (i, n) in nodes.iter().enumerate() {
        if n.key.is_empty() {
            return Ok(None);
        }
        if index.insert(n.key, i).is_some() {
            return Ok(None);
        }
    }
    let mut kids: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    let mut order: Vec<usize> = Vec::with_capacity(nodes.len());
    let mut fork = false;
    for (i, n) in nodes.iter().enumerate() {
        if let Some(&p) = index.get(n.parent) {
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
    let mut owners = vec![
        OwnerSpec {
            owner: String::new(),
            parent: String::new(),
        },
        OwnerSpec {
            owner: base.to_string(),
            parent: String::new(),
        },
    ];
    let mut owner_slot = vec![0u32; nodes.len()];
    owner_slot[order[0]] = 1;
    let mut assignments = Vec::with_capacity(nodes.len());
    for &i in &order {
        let slot = owner_slot[i];
        assignments.push((i, slot));
        let children = &kids[i];
        if slot == 0 || children.is_empty() {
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
                owner_slot[c] = slot;
            } else if keep_forks {
                let parent_owner = owners[slot as usize].owner.clone();
                let fork_owner = format!("{base}-{}", nodes[c].key);
                let new_slot = owners.len() as u32;
                owners.push(OwnerSpec {
                    owner: fork_owner,
                    parent: parent_owner,
                });
                owner_slot[c] = new_slot;
            }
        }
    }
    Ok(Some(BranchPlan { owners, assignments }))
}
