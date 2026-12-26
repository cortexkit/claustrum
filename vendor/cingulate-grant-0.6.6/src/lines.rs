//! One plain sentence for each row of a permission or a refusal, so that every
//! app shows the same words for what a person signs.

use super::{
    decode::clean_char,
    deny::{DenyHolder, DenyRow},
    place,
    render::{destination_parts, render, NamedId, Names, BROWSER},
    Effect, GrantPayload, Holder, Resource, ResourceKind, Subject, SubjectKind,
};

const MAX_LINE_CHARS: usize = 400;
/// The longest that a name may be once a sentence is too long: the later ones
/// are tried only when the earlier ones aren't enough.
const NAME_CHARS: [usize; 3] = [60, 24, 12];
/// A label with more words than this is set off from the others with a comma.
const PLAIN_WORDS: usize = 3;
/// With names, a label and a target of this length, the longest sentence still
/// has room for the longest resource, which is never cut.
const MIN_CUT_CHARS: usize = 12;

enum Part {
    Text(String),
    /// A name that an authority serves. It can have any length and content.
    Name(String),
    /// What may be done, or may not.
    Labels(Vec<String>),
    /// Where a secret may be sent, and what stands before the last one.
    Targets(Vec<String>, &'static str),
}

#[derive(Clone, Copy)]
struct Limits {
    labels: usize,
    targets: usize,
    name_chars: usize,
    label_chars: usize,
    target_chars: usize,
}

struct Sentence {
    parts: Vec<Part>,
    /// The sentence says what may not be done.
    refusal: bool,
}

impl Sentence {
    fn text(&mut self, text: impl Into<String>) {
        self.parts.push(Part::Text(text.into()));
    }

    fn name(&mut self, name: &str) {
        self.parts.push(Part::Name(name.into()));
    }

    fn labels<'a>(&mut self, labels: impl Iterator<Item = &'a str>) {
        self.parts
            .push(Part::Labels(labels.map(lowercase_first).collect()));
    }

    fn write(&self, limits: Limits) -> String {
        let mut text = String::new();
        let mut parts = self.parts.iter().peekable();
        while let Some(part) = parts.next() {
            match part {
                Part::Text(fixed) => text.push_str(fixed),
                Part::Name(name) => text.push_str(&cut(name, limits.name_chars)),
                Part::Labels(labels) => {
                    let (last, omitted) = if self.refusal {
                        ("or", ["other", "others"])
                    } else {
                        ("and", ["more", "more"])
                    };
                    // Without commas the end of a longer label could be read as part of
                    // the others: "may read, and change things after asking you, with Notes".
                    let several = labels.len() > 1 && limits.labels >= labels.len();
                    let long = |label: &String| label.split_whitespace().count() > PLAIN_WORDS;
                    let comma = |set_off| if several && set_off { "," } else { "" };
                    text.push_str(&list(
                        labels,
                        limits.labels,
                        limits.label_chars,
                        &format!("{} {last} ", comma(labels.iter().any(long))),
                        (last, omitted),
                    ));
                    if parts.peek().is_some() {
                        text.push_str(comma(labels.last().is_some_and(long)));
                    }
                }
                Part::Targets(targets, last_separator) => text.push_str(&list(
                    targets,
                    limits.targets,
                    limits.target_chars,
                    last_separator,
                    ("and", ["more", "more"]),
                )),
            }
        }
        text.push('.');
        text.chars()
            .map(|c| if clean_char(c) { c } else { '\u{fffd}' })
            .collect()
    }

    /// The sentence in at most 400 characters. A longer one says how many labels
    /// it leaves out, then how many targets. Only if that isn't enough, names are
    /// cut, and at last a single label and a single target. The resource is
    /// always there in full.
    fn finish(self) -> String {
        let text = self.write(Limits {
            labels: usize::MAX,
            targets: usize::MAX,
            name_chars: usize::MAX,
            label_chars: usize::MAX,
            target_chars: usize::MAX,
        });
        if text.chars().count() <= MAX_LINE_CHARS {
            return text;
        }
        let mut labels: &[String] = &[];
        let mut targets: &[String] = &[];
        for part in &self.parts {
            match part {
                Part::Labels(list) => labels = list,
                Part::Targets(list, _) => targets = list,
                _ => {}
            }
        }
        let limits = |labels, targets, name_chars| Limits {
            labels,
            targets,
            name_chars,
            label_chars: usize::MAX,
            target_chars: usize::MAX,
        };
        let whole = |name_chars| {
            (1..=labels.len().max(1))
                .rev()
                .map(move |shown| limits(shown, targets.len(), name_chars))
                .chain(
                    (1..targets.len())
                        .rev()
                        .map(move |shown| limits(1, shown, name_chars)),
                )
        };
        // Takes from one item as much as the sentence is too long.
        let room = |items: &[String], limits: Limits| {
            let over = self.write(limits).chars().count();
            let over = over.saturating_sub(MAX_LINE_CHARS);
            let length = items.first().map_or(0, |item| item.chars().count());
            length.saturating_sub(over).max(MIN_CUT_CHARS)
        };
        let shorter_label = |name_chars| {
            let limits = limits(1, 1, name_chars);
            Limits {
                label_chars: room(labels, limits),
                ..limits
            }
        };
        let shorter_target = |name_chars| {
            let limits = Limits {
                label_chars: MIN_CUT_CHARS,
                ..limits(1, 1, name_chars)
            };
            Limits {
                target_chars: room(targets, limits),
                ..limits
            }
        };
        let text = whole(usize::MAX)
            .chain(whole(NAME_CHARS[0]))
            .chain([
                shorter_label(NAME_CHARS[0]),
                shorter_label(NAME_CHARS[1]),
                shorter_target(NAME_CHARS[1]),
                shorter_target(NAME_CHARS[2]),
            ])
            .map(|limits| self.write(limits))
            .find(|text| text.chars().count() <= MAX_LINE_CHARS);
        // The last limits always leave a sentence that is short enough.
        text.unwrap_or_else(|| cut(&self.write(limits(1, 1, MIN_CUT_CHARS)), MAX_LINE_CHARS))
    }
}

fn cut(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.into()
    } else {
        text.chars()
            .take(max.saturating_sub(1))
            .chain(['…'])
            .collect()
    }
}

/// Joins `items`, or the first `shown` of them and how many are left out.
fn list(
    items: &[String],
    shown: usize,
    item_chars: usize,
    last_separator: &str,
    (word, omitted): (&str, [&str; 2]),
) -> String {
    let texts: Vec<_> = items
        .iter()
        .take(shown)
        .map(|item| cut(item, item_chars))
        .collect();
    let left_out = items.len() - texts.len();
    if left_out > 0 {
        let noun = omitted[usize::from(left_out > 1)];
        return format!("{} {word} {left_out} {noun}", texts.join(", "));
    }
    match texts.split_last() {
        Some((last, rest)) if !rest.is_empty() => {
            format!("{}{last_separator}{last}", rest.join(", "))
        }
        _ => texts.join(", "),
    }
}

fn lowercase_first(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map(|first| first.to_lowercase().chain(chars).collect())
        .unwrap_or_default()
}

fn built_in_browser(kind: SubjectKind, id: &str) -> bool {
    kind == SubjectKind::Ability && id == BROWSER
}

/// One sentence for each row, in payload order: what the holder may do once the
/// person has said yes. For example "Cedar may send email with Gmail to
/// anna@example.com."
///
/// The words are the labels of the row's groups and actions, first what reads, then
/// what changes and what sends. The names are the ones on the card that [`render`]
/// gives. A sentence has at most 400
/// characters. A longer one says how many labels or destinations it leaves out;
/// the resource is always complete.
///
/// The sentence doesn't replace the card: it names neither the computers nor how
/// long the permission counts nor an automation's HTTP methods.
pub fn permission_lines(payload: &GrantPayload, names: &Names) -> Vec<String> {
    render(payload, names)
        .rows
        .iter()
        .zip(payload.rows())
        .map(|(card, row)| {
            let mut line = Sentence {
                parts: Vec::new(),
                refusal: false,
            };
            match row.holder() {
                Holder::Project { .. } => line.text("Everybody in "),
                Holder::Flow { .. } => line.text("The automation "),
                _ => {}
            }
            line.name(&card.holder.name);
            line.text(match row.holder() {
                Holder::Agent {
                    workers: Some(true),
                    ..
                } => " and its workers may ",
                _ => " may ",
            });
            let Subject {
                kind,
                id,
                destination,
            } = row.subject();
            if row.input.signs_in() {
                // The sites are what the person knows, so they come before the name.
                let sites = destination
                    .iter()
                    .flat_map(|login| destination_parts(login, None).1)
                    .collect();
                line.text("sign in to ");
                line.parts.push(Part::Targets(sites, " and "));
                line.text(" with the ");
                line.name(&lowercase_first(&card.subject.name));
                return line.finish();
            }
            if *kind == SubjectKind::Secret {
                // Its one action is "Use this secret", and its name says "Secret" too.
                line.text("use the ");
                line.name(&lowercase_first(&card.subject.name));
            } else {
                let mut labels: Vec<_> = (row.groups().iter())
                    .map(|group| (group.effect, group.label.as_str()))
                    .chain((row.actions().iter()).map(|a| (a.effect, a.label.as_str())))
                    .collect();
                // The payload has them by id, which means nothing to a person.
                labels.sort_by_key(|(effect, _)| match effect {
                    Effect::Read => 0,
                    Effect::Change => 1,
                    Effect::Send => 2,
                });
                line.labels(labels.into_iter().map(|(_, label)| label));
                if !built_in_browser(*kind, id) {
                    line.text(" with ");
                    line.name(&card.subject.name);
                }
            }
            if let Some(resource) = row.resource() {
                line.text(format!("{}{}", preposition(resource), resource.label));
            }
            if let Some(destination) = destination {
                let (verb, targets) =
                    destination_parts(destination, card.subject.destination_computer.as_ref());
                line.text(format!(", {}", lowercase_first(verb)));
                line.parts.push(Part::Targets(targets, ", "));
            }
            line.finish()
        })
        .collect()
}

fn preposition(resource: &Resource) -> &'static str {
    if resource.kind == ResourceKind::Email {
        " to "
    } else {
        " on "
    }
}

/// The sentence for one row of a refusal. `holder` and `subject` are the ones on
/// its card.
pub(super) fn refusal_line(row: &DenyRow, holder: &NamedId, subject: &NamedId) -> String {
    let mut line = Sentence {
        parts: Vec::new(),
        refusal: true,
    };
    match row.holder() {
        DenyHolder::EveryAgent => line.text("No Fonso may "),
        DenyHolder::Project { .. } => {
            line.text("No Fonso in ");
            line.name(&holder.name);
            line.text(" may ");
        }
        DenyHolder::Agent { .. } => {
            line.name(&holder.name);
            line.text(" may not ");
        }
    }
    let browser = built_in_browser(row.subject().kind, &row.subject().id);
    let resource = row.resource().map(|resource| {
        let text = match resource.kind {
            ResourceKind::Website => place::refused_website(&resource.key),
            _ => None,
        };
        (resource, text.unwrap_or_else(|| resource.label.clone()))
    });
    let with_subject = |line: &mut Sentence| {
        if !browser {
            line.text(" with ");
            line.name(&subject.name);
        }
    };
    match (row.actions(), resource) {
        (Some(actions), resource) => {
            line.labels(actions.iter().map(|action| action.label.as_str()));
            with_subject(&mut line);
            if let Some((resource, text)) = resource {
                line.text(format!("{}{text}", preposition(resource)));
            }
        }
        (None, Some((resource, text))) if resource.kind == ResourceKind::Website => {
            line.text(format!("open {text}"));
            with_subject(&mut line);
        }
        (None, Some((resource, text))) if resource.kind == ResourceKind::Email => {
            line.text(format!("email {text}"));
            with_subject(&mut line);
        }
        (None, resource) => {
            line.text("use ");
            line.name(&subject.name);
            if let Some((resource, text)) = resource {
                line.text(format!("{}{text}", preposition(resource)));
            }
        }
    }
    line.finish()
}

#[cfg(test)]
mod tests {
    use super::{Part, Sentence, MAX_LINE_CHARS};

    fn sentence(name: &str, labels: &[String], resource: usize, targets: &[String]) -> String {
        Sentence {
            parts: vec![
                Part::Text("The automation ".into()),
                Part::Name(name.into()),
                Part::Text(" may ".into()),
                Part::Labels(labels.to_vec()),
                Part::Text(" with ".into()),
                Part::Name(name.into()),
                Part::Text(format!(" on {}", "r".repeat(resource))),
                Part::Text(", sent only to ".into()),
                Part::Targets(targets.to_vec(), ", "),
            ],
            refusal: false,
        }
        .finish()
    }

    #[test]
    fn labels_go_before_targets_and_names_go_last() {
        let labels: Vec<_> = (0..5).map(|i| format!("{i}{}", "l".repeat(99))).collect();
        let targets = ["a.example".to_owned(), "b.example".to_owned()];
        let line = sentence("Cedar", &labels, 7, &targets);
        assert!(line.contains(" and 2 more with Cedar on "), "{line}");
        assert!(line.ends_with("sent only to a.example, b.example."));

        let long = vec!["t".repeat(120); 8];
        let line = sentence("Cedar", &labels[..1], 7, &long);
        assert!(line.contains(&format!(" may {} with Cedar", labels[0])));
        assert!(line.ends_with("t and 7 more."), "{line}");

        let line = sentence(&"n".repeat(1024), &labels[..1], 7, &targets);
        assert!(line.contains(&format!("{}…", "n".repeat(59))), "{line}");
        assert!(line.contains(&labels[0]), "{line}");
        assert!(line.ends_with("sent only to a.example, b.example."));
    }

    #[test]
    fn every_line_fits_and_keeps_its_resource() {
        for name in [1, 60, 61, 5_000] {
            for label in [1, 120] {
                for labels in [1, 2, 32] {
                    for resource in [1, 120, 279] {
                        for (target, targets) in [(1, 1), (300, 8), (3_000, 1)] {
                            let targets = vec!["t".repeat(target); targets];
                            let line = sentence(
                                &"n".repeat(name),
                                &vec!["l".repeat(label); labels],
                                resource,
                                &targets,
                            );
                            assert!(line.chars().count() <= MAX_LINE_CHARS, "{line}");
                            assert!(line.contains(&format!(" on {}, sent", "r".repeat(resource))));
                            assert!(line.ends_with('.'), "{line}");
                        }
                    }
                }
            }
        }
    }
}
