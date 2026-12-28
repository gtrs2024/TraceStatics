// The investigation report. All content arrives as JSON text in `data`, and text from
// JSON is always shown as it is. It is never read as Typst markup.
//
// Set like a laboratory form: black on white, ruled fields, and numbers on sections,
// findings, tables and figures. Colour means how serious a sign is, and nothing else.

#let data = json(bytes(sys.inputs.data))
#let report-number = data.case.number + "-" + data.label

#let ink = rgb("#0a0a0a")
#let soft = rgb("#575757")
#let hair = rgb("#c4c4c4")
#let pale = rgb("#ececec")
#let level-colours = (high: rgb("#c1121f"), medium: rgb("#935000"), low: rgb("#1d5fc4"))
#let level-fills = (high: rgb("#dc2f3c"), medium: rgb("#d97b0d"), low: rgb("#4a86e8"))
#let on-black = (high: rgb("#ff7a7f"), medium: rgb("#ffb454"), low: rgb("#8ab8ff"))

#let side-width = 34mm
#let side-gap = 6mm

#set document(title: "Investigation report " + report-number, author: data.case.examiner)
#set text(font: ("Helvetica Neue", "Arial", "Liberation Sans"), size: 9.5pt, fill: ink, lang: "en")
#set par(leading: 0.58em, spacing: 0.9em)
#set list(marker: [–], body-indent: 6pt, spacing: 0.75em)
#set page(
  paper: "a4",
  margin: (x: 20mm, top: 27mm, bottom: 23mm),
  header-ascent: 8mm,
  footer-descent: 7mm,
  header: context if here().page() > 1 {
    set text(8pt)
    grid(
      columns: (1fr, auto),
      inset: (bottom: 5pt),
      stroke: (bottom: 0.6pt + ink),
      [*Investigation report* #h(6pt) #report-number], [Made #data.created_at],
    )
  },
  footer: context {
    set text(7.5pt, fill: soft)
    grid(
      columns: (1fr, auto),
      [TraceStatics #data.tool_version. Custody log entry #data.integrity.log_length, hash #data.integrity.latest_hash.slice(0, 16)…],
      text(fill: ink)[Page #here().page() of #counter(page).final().first()],
    )
  },
)

// --- Building blocks --------------------------------------------------------------------

// Long names, paths and links have no spaces. An empty box lets them wrap without adding
// any character that would be copied along with the text. They break after punctuation
// where they can, but not just before a file extension. A stretch without punctuation can
// break anywhere.
#let break-after = regex("[^/\\\\._=&?,;:@-]*[/\\\\._=&?,;:@-]+[\\])]*|[^/\\\\._=&?,;:@-]+")
#let wrap(body) = {
  for piece in body.matches(regex("\S+|\s+")) {
    if piece.text.clusters().len() <= 18 { piece.text; continue }
    let parts = piece.text.matches(break-after).map(part => part.text.clusters())
    let unbroken = 0
    for (index, part) in parts.enumerate() {
      if part.len() > 18 { part.chunks(4).map(chunk => chunk.join()).join(box()) } else { part.join() }
      unbroken += part.len()
      let extension-next = part.last() == "." and parts.at(index + 1, default: ()).len() <= 5
      if not extension-next or unbroken > 18 { box(); unbroken = 0 }
    }
  }
}
#let mono(body, size: 7.8pt) = text(font: "DejaVu Sans Mono", size: size, body)
#let quiet(body) = text(8pt, fill: soft, body)
#let paragraphs(entries) = for entry in entries { par(wrap(entry)) }

#let bars(level, colours: level-colours) = {
  let filled = (low: 1, medium: 2, high: 3).at(level, default: 0)
  let colour = colours.at(level, default: soft)
  box(stack(
    dir: ltr,
    spacing: 1pt,
    ..range(3).map(index => align(bottom, rect(
      width: 2.1pt,
      height: 2.3pt * (index + 1),
      stroke: 0.4pt + colour,
      fill: if index < filled { colour },
    ))),
  ))
}
#let level-mark(level, name, colours: level-colours) = box[#bars(level, colours: colours)#h(4pt)#text(fill: colours.at(level, default: soft), weight: "bold", name)]

#let place-text(entry) = {
  let steps = entry.trail + if entry.offset != none { (entry.offset.replace(" ", "\u{a0}"),) } else { () }
  if steps.len() > 0 { steps.map(wrap).join([ › ]) } else [The file as a whole]
}

// A heading in the margin column, with its text beside it.
#let side(name, body, note: none) = block(above: 13pt, below: 13pt, grid(
  columns: (side-width, 1fr),
  column-gutter: side-gap,
  [#heading(level: 3, outlined: false, name)#if note != none { v(-3pt); quiet(note) }],
  body,
))

// Ruled fields, as on a form.
#let field(name, value, span: 2) = grid.cell(colspan: span)[#quiet(name)#v(-3.5pt)#value]
#let form(..cells) = grid(
  columns: (1fr,) * 6,
  stroke: 0.5pt + ink,
  inset: (x: 6pt, top: 5.5pt, bottom: 7pt),
  ..cells,
)

#let ruled(columns, header, rows, ..options) = table(
  columns: columns,
  stroke: (x, y) => (
    top: if y == 0 { 0.8pt + ink } else if y == 1 { 0.5pt + ink } else { 0.4pt + hair },
    bottom: 0.8pt + ink,
  ),
  inset: (x, y) => (left: if x == 0 { 0pt } else { 5pt }, right: 5pt, y: 5pt),
  table.header(..header.map(name => text(8pt, weight: "bold", name))),
  ..rows.flatten(),
  ..options,
)

#show figure: set align(left)
#show figure: set block(breakable: true, above: 14pt, below: 14pt)
#show figure.where(kind: table): set figure.caption(position: top)
#show figure.caption: it => block(below: 7pt, above: 7pt, text(8.5pt)[*#it.supplement #context it.counter.display(it.numbering).* #it.body])

#set heading(numbering: (..numbers) => if numbers.pos().len() == 1 { numbering("1", ..numbers) })
#show heading.where(level: 1): it => block(above: 26pt, below: 13pt, width: 100%, sticky: true, stroke: (top: 2pt + ink), inset: (top: 7pt))[
  #set text(15pt, weight: "bold")
  #counter(heading).display(it.numbering)#h(9pt)#it.body
]
#show heading.where(level: 2): it => it.body
#show heading.where(level: 3): it => block(below: 0.9em, text(9.5pt, weight: "bold", it.body))

// --- Cover sheet ------------------------------------------------------------------------

#block(fill: ink, width: 100%, outset: (x: 20mm, top: 27mm), inset: (top: 12mm, bottom: 11mm))[
  #set text(fill: white)
  #place(top + left, dy: -22mm, grid(
    columns: 2,
    column-gutter: 7pt,
    align: horizon,
    box(width: 13pt, height: 13pt)[
      #place(polygon(fill: white, (4.3pt, 0pt), (13pt, 0pt), (13pt, 13pt), (4.3pt, 13pt), (0pt, 8.6pt), (0pt, 4.4pt)))
      #place(dx: 3pt, dy: 4.9pt, circle(radius: 1.6pt, fill: ink))
    ],
    text(11pt, weight: "bold")[TraceStatics],
  ))
  #place(top + right, dy: -20.6mm, text(9.5pt, report-number))
  #let size = if data.case.title.clusters().len() > 60 { 16pt } else { 27pt }
  #set par(leading: 0.42em, spacing: 0.5em)
  #text(27pt, weight: "bold")[Investigation report]

  #text(size, wrap(data.case.title))
]
#v(5mm)

#let analyzed = data.items.filter(item => item.analyzed).len()
#form(
  field([Case number], data.case.number),
  field([Report number], data.label),
  field([Report made], data.created_at),
  field([Examiner], wrap(data.case.examiner)),
  field([Case opened], data.case.created_at),
  field([Files], [#data.items.len()#if data.items.len() > 0 { if analyzed == data.items.len() [, all analyzed] else [, of which #analyzed analyzed] }]),
)

#v(2mm)
#if data.case.description.len() > 0 { side([Reason for the examination], paragraphs(data.case.description)) }
#side([Result])[
  #text(11pt, weight: "bold", data.summary)

  #if data.timeline.contradictions.len() > 0 [#data.timeline.summary Section 3 lists them.]

  #if data.integrity.intact [#if data.items.len() > 0 [Every stored file still matches the hash taken when it was received, and the] else [The] custody log is unbroken.] else {
    block(fill: level-colours.high, width: 100%, inset: 7pt, text(fill: white)[*The integrity check failed. Do not rely on this report until the cause is known.* Section 2 names what changed.])
  }
]
#side([Examiner's conclusion])[
  #if data.conclusion.len() > 0 { paragraphs(data.conclusion) } else { text(fill: soft)[The examiner has not added a conclusion.] }
]
#block(breakable: false, above: 16pt, below: 20pt, form(
  field([Name], wrap(data.case.examiner)),
  field([Signature], v(9mm)),
  field([Date], v(9mm)),
))

#block(width: 100%, stroke: (top: 2pt + ink), inset: (top: 8pt), below: 12pt, sticky: true, text(11pt, weight: "bold")[Contents])
#[
  #set outline.entry(fill: repeat(gap: 2.5pt, text(fill: hair)[.]))
  #show outline.entry.where(level: 1): set text(weight: "bold")
  #show outline.entry.where(level: 1): set block(above: 9pt)
  #show outline.entry.where(level: 2): set block(above: 6.5pt)
  #outline(title: none, depth: if data.items.len() > 20 { 1 } else { 2 }, indent: 5mm)
]

// --- Results ----------------------------------------------------------------------------

#pagebreak(weak: true)
= Results

#if data.items.len() > 0 [A file is rated by its most serious finding, not by a total. Appendix B explains the ratings.] else [No files have been added to this case, so there is nothing to report.]

#let sign-cell(level) = box(width: 5.4mm, height: 3.4mm, fill: pale, {
  let share = (low: 32%, medium: 68%, high: 100%).at(level, default: 0%)
  if share > 0% { place(bottom, rect(width: 100%, height: share, fill: level-fills.at(level))) }
})

#if data.items.len() > 0 {
  figure(
    kind: table,
    supplement: [Table],
    caption: [Rating of each file, and the kinds of sign found in it],
    {
      table(
        columns: (13mm, 1fr, 33mm) + (7mm,) * data.kinds.len(),
        align: (x, y) => (if x > 2 { center } else { left }) + (if y == 0 { bottom } else { horizon }),
        stroke: (x, y) => (
          top: if y == 0 { 0.8pt + ink } else if y == 1 { 0.5pt + ink } else { 0.4pt + hair },
          bottom: 0.8pt + ink,
        ),
        inset: (x, y) => (left: if x == 0 { 0pt } else if x > 2 { 0.8mm } else { 5pt }, right: if x > 2 { 0.8mm } else { 5pt }, y: 5pt),
        table.header(
          ..([Item], [File and main reason], [Rating]).map(name => text(8pt, weight: "bold", name)),
          ..data.kinds.map(name => rotate(-90deg, reflow: true, text(8pt, name))),
        ),
        ..data.items.map(item => (
          strong(item.label),
          [#strong(wrap(item.name)) #if item.main_reason != "" [\ #quiet(wrap(item.main_reason))]],
          level-mark(item.level, item.level_name),
          ..item.signs.map(sign-cell),
        )).flatten(),
      )
      v(-4pt)
      quiet[#sign-cell("high") #h(2pt) High #h(9pt) #sign-cell("medium") #h(2pt) Medium #h(9pt) #sign-cell("low") #h(2pt) Low #h(9pt) An empty box means no sign of that kind.]
    },
  )
}

#if data.shared.len() > 0 {
  figure(
    kind: table,
    supplement: [Table],
    caption: [Addresses that more than one file names],
    {
      ruled((1fr, 1fr), ([Address], [Named in]), data.shared.map(entry => (mono(wrap(entry.address)), entry.items.join(", "))))
      v(-4pt)
      quiet[A shared address is a lead. It does not prove that the files come from the same person.#if data.shared_left_out > 0 [ #data.shared_left_out more are not shown.]]
    },
  )
}

= Integrity of the evidence

#let integrity = data.integrity
#side([Result of the check])[
  #if integrity.intact [
    *Everything matched when this report was made.* #if integrity.items > 0 [Every stored file was hashed again and compared with the custody log. The log itself is unbroken.] else [The case holds no files yet. The custody log is unbroken.]
  ] else {
    text(fill: level-colours.high)[*The check failed. Do not rely on this report until the cause is known.*]
    for problem in integrity.problems { list.item(wrap(problem)) }
  }
]
#side([State of the log])[
  Entry #integrity.log_length has the hash below. It covers every earlier entry, so a copy of it kept elsewhere shows any later change.

  #mono(integrity.latest_hash)
]

// --- Timeline ---------------------------------------------------------------------------

// The shape says who wrote a date. Black marks a contradiction, which is about trust and
// not about danger, so it has no severity colour.
#let date-mark(source, disputed: false) = {
  let colour = if disputed { ink } else { rgb("#8c8c8c") }
  let size = if disputed { 6.5pt } else { 5pt }
  box(width: size, height: size, baseline: 5%, if source == "recorded" {
    rect(width: 100%, height: 100%, fill: colour, stroke: 1pt + white)
  } else if source == "disk" {
    circle(width: 100%, fill: white, stroke: 1.2pt + colour)
  } else {
    circle(width: 100%, fill: colour, stroke: 1pt + white)
  })
}

#let history = data.timeline
#if data.items.len() > 0 [
  = Timeline

  #strong(history.summary) #if history.contradictions.len() > 0 [Contradictions question the dates, not the safety of a file, so they do not change its rating.] Only the dates recorded by TraceStatics are sealed in the custody log. All others are easy to change.

  #if history.chart != none {
    let row-height = 15pt
    figure(
      kind: image,
      supplement: [Figure],
      caption: [When each file was made, changed and received],
      block(breakable: false, width: 100%, {
        let rows = history.chart.rows
        grid(
          columns: (13mm, 1fr),
          rows: row-height,
          align: horizon,
          ..rows.map(row => (
            text(8.5pt, weight: "bold", row.item),
            block(width: 100%, height: row-height, {
              for tick in history.chart.ticks {
                place(top + left, dx: tick.position * 100%, line(angle: 90deg, length: row-height, stroke: 0.4pt + hair))
              }
              place(horizon + left, line(length: 100%, stroke: 0.4pt + hair))
              for gap in history.chart.breaks {
                place(top + left, dx: gap.start * 100%, rect(width: (gap.end - gap.start) * 100%, height: row-height, fill: pale))
              }
              for (first, last) in row.spans {
                place(horizon + left, dx: first * 100%, line(length: (last - first) * 100%, stroke: 1.6pt + ink))
              }
              for mark in row.marks {
                let half = if mark.disputed { 3.25pt } else { 2.5pt }
                place(horizon + left, dx: mark.position * 100% - half, date-mark(mark.source, disputed: mark.disputed))
              }
            }),
          )).flatten(),
          [],
          block(width: 100%, height: row-height, for tick in history.chart.ticks {
            if tick.position > 0.92 { // Centered, it would run off the page.
              place(top + right, dy: 2pt, quiet(tick.name))
            } else {
              place(top + left, dy: 2pt, dx: tick.position * 100% - 15mm, box(width: 30mm, align(center, quiet(tick.name))))
            }
          }),
          ..if history.chart.breaks.len() > 0 {
            ([], block(width: 100%, height: row-height, for gap in history.chart.breaks {
              place(top + left, dx: (gap.start + gap.end) * 50% - 15mm, box(width: 30mm, align(center, quiet(gap.name))))
            }))
          },
        )
        quiet[
          #for entry in history.sources [#date-mark(entry.source) #h(2pt) #entry.name #h(9pt)]
          #if history.contradictions.len() > 0 [#date-mark("inside", disputed: true) #h(2pt) Black: contradicts another date]
          #if history.chart.breaks.len() > 0 [#h(9pt) #box(width: 6pt, height: 6pt, fill: pale) #h(2pt) No dates, drawn shorter]
          #if history.chart.rows_left_out > 0 [\ Files with contradictions come first. #history.chart.rows_left_out more files are not drawn.]
          #if history.chart.outside > 0 [\ Dates before 1970 or after 2100 are not drawn.]
        ]
      }),
    )
  }

  #if history.contradictions.len() > 0 {
    figure(
      kind: table,
      supplement: [Table],
      caption: [Dates that contradict each other],
      ruled(
        (13mm, 1fr, 1fr),
        ([Item], [Contradiction], [What the file says]),
        history.contradictions.map(found => (
          strong(found.item),
          [#strong(found.title) \ #text(8.5pt, found.why)],
          for (index, fact) in found.facts.enumerate() {
            block(above: if index == 0 { 0pt } else { 6pt }, below: 0pt)[#text(8.5pt, wrap(fact.detail))#if fact.trail.len() > 0 [ \ #quiet(place-text(fact))]]
          },
        )),
      ),
    )
  }

  #figure(
    kind: table,
    supplement: [Table],
    caption: [All dates in order],
    {
      ruled(
        (42mm, 13mm, 1fr, 1fr),
        ([Time], [Item], [What happened], [Who says so]),
        history.dates.map(entry => (
          [#if entry.disputed { strong(entry.time) } else { entry.time }#if not entry.zone_known [ \ #quiet[zone not known]]],
          strong(entry.item),
          entry.event,
          [#date-mark(entry.source, disputed: entry.disputed) #h(2pt) #history.sources.find(known => known.source == entry.source).name#if entry.trail.len() > 0 [ \ #quiet(place-text(entry))]],
        ).map(cell => text(8.5pt, cell))),
      )
      if history.dates_left_out > 0 { v(-4pt); quiet[#history.dates_left_out more dates are not shown. Dates that contradict each other are kept first.] }
    },
  )
]

// --- Items ------------------------------------------------------------------------------

#if data.items.len() > 0 [= Examination of each file]

// Kept on one page, unless it is so long that it might not fit on one.
#let is-long(finding) = finding.evidence.map(entry => entry.detail.len() + entry.trail.map(str.len).sum(default: 0)).sum(default: 0) + finding.why.len() > 1500
#let finding-block(finding) = block(breakable: is-long(finding), above: 0pt, below: 0pt, width: 100%, stroke: (top: 0.5pt + ink), inset: (top: 7pt, bottom: 11pt), grid(
  columns: (side-width, 1fr),
  column-gutter: side-gap,
  [*#finding.number* \ #level-mark(finding.level, finding.level_name)],
  [
    #block(sticky: true, below: 6pt, text(10.5pt, weight: "bold", wrap(finding.title)))
    #wrap(finding.why)
    #if finding.evidence.len() > 0 {
      table(
        columns: (1fr, 1fr),
        stroke: (x, y) => (top: 0.4pt + hair, bottom: 0.4pt + hair),
        inset: (x, y) => (left: if x == 0 { 0pt } else { 6pt }, right: 6pt, y: 4.5pt),
        table.header(quiet[Evidence], quiet[Where it is]),
        ..finding.evidence.map(entry => (mono(wrap(entry.detail)), text(8.5pt, place-text(entry)))).flatten()
      )
    }
    #quiet[Rule #wrap(finding.code)#if finding.count > 1 [, seen #finding.count times]]
  ],
))

#let byte-colours = (zero: rgb("#767676"), printable: ink, control: soft, high-byte: soft)
#let run-text(run, body) = {
  if run.style.starts-with("mark-") {
    let level = run.style.slice(5)
    let (fill, colour) = if level == "signature" { (ink, white) } else { (on-black.at(level, default: hair), ink) }
    box(fill: fill, outset: (x: 1pt, y: 2pt), text(fill: colour, body))
  } else {
    text(fill: byte-colours.at(run.style, default: ink), body)
  }
}
#let bytes-figure(item) = {
  let view = item.excerpt
  figure(
    kind: image,
    supplement: [Figure],
    caption: [Bytes #view.first to #view.last of #wrap(item.name), which has #item.size],
    block(breakable: false, width: 100%, stroke: 0.5pt + ink, inset: 9pt)[
      #set par(leading: 0.75em)
      #grid(
        columns: (auto, auto, auto),
        column-gutter: 1fr,
        row-gutter: 6.5pt,
        ..view.rows.map(row => (
          mono(text(fill: soft, row.address)),
          mono(row.runs.map(run => run-text(run, run.hex)).join(" ")),
          mono(row.runs.map(run => run-text(run, run.text.replace("·", ".").replace(" ", "\u{a0}"))).join()),
        )).flatten()
      )
      #v(3pt)
      #for mark in view.marks {
        let fill = if mark.level == "signature" { ink } else { on-black.at(mark.level, default: hair) }
        block(above: 5pt, below: 0pt, text(8pt)[#box(width: 6pt, height: 6pt, fill: fill) #h(3pt) Byte #mark.offset: #wrap(mark.name)])
      }
    ],
  )
}

#for (index, item) in data.items.enumerate() [
  #if index > 0 { v(20pt, weak: true) }
  #block(breakable: item.name.len() + item.path.len() > 600, below: 14pt)[
    #block(fill: ink, width: 100%, inset: (x: 7pt, y: 7pt), below: 0pt, sticky: true, grid(
      columns: (1fr, auto),
      column-gutter: 10pt,
      text(12pt, fill: white, weight: "bold")[#heading(level: 2)[#item.label#h(9pt)#wrap(item.name)]],
      align(horizon, level-mark(item.level, item.level_name, colours: on-black + ("none": white, unknown: white))),
    ))
    #form(
      field([Real type], span: 4)[
        #item.type
        #for entry in item.basis [\ #quiet[#wrap(entry.detail)#if entry.offset != none [, at #entry.offset]]]
      ],
      field([Extension], wrap(item.extension)),
      field([Size], item.size),
      field([Received], item.received_at),
      field([Last modified], item.modified_at),
      field([Created], item.created_at),
      field([Original place], span: 4, wrap(item.path)),
      field([SHA-256], span: 6, mono(item.sha256)),
      field([SHA-1], span: 3, mono(item.sha1, size: 7.2pt)),
      field([MD5], span: 3, mono(item.md5, size: 7.2pt)),
    )
    #if not item.analyzed [
      #side([Findings])[This file has not been analyzed, so nothing is known about its content.]
    ] else if item.findings.len() == 0 [
      #side([Findings])[No suspicious signs were found. That does not prove the file is safe.]
    ]
  ]
  #if item.analyzed [
    #if item.findings.len() > 0 {
      for finding in item.findings {
        finding-block(finding)
        if item.excerpt != none and item.excerpt.finding == finding.code { bytes-figure(item) }
      }
    }
    #if item.contradictions.len() > 0 {
      side([Dates that contradict])[
        #for title in item.contradictions { list.item(title) }
        #quiet[Section 3 shows the dates.]
      ]
    }
    #if item.metadata.len() > 0 {
      side([What it says about itself], note: [Easy to fake. These are claims, not proof.])[
        #ruled((1fr, 1.5fr, 1fr), ([Detail], [Value], [Where it is]), item.metadata.map(entry => (
          wrap(entry.name), wrap(entry.value), text(8.5pt, place-text((..entry, offset: none))),
        )))
        #if item.metadata_left_out > 0 { quiet[#item.metadata_left_out more are not shown.] }
      ]
    }
    #if item.links.len() > 0 {
      side([Links and addresses], note: [Rewritten so that nobody opens one by accident.])[
        #ruled((1.5fr, 1fr), ([Address], [Where it is]), item.links.map(link => (
          [#mono(wrap(link.value)) #if link.note != "" [\ #quiet(wrap(link.note))]], text(8.5pt, place-text(link)),
        )))
        #if item.links_left_out > 0 { quiet[#item.links_left_out more are not shown.] }
      ]
    }
    #side([Extent])[
      #item.parts #if item.parts == 1 [part was] else [parts were] examined with #item.rules YARA rules.
      #if item.limits.len() > 0 {
        [Not covered:]
        for limit in item.limits { list.item(wrap(limit)) }
      }
    ]
  ]
]

// --- Appendices -------------------------------------------------------------------------

#counter(heading).update(0)
#set heading(numbering: (..numbers) => if numbers.pos().len() == 1 { [Appendix #numbering("A", ..numbers)] })

#page(flipped: true)[
  = Custody log

  Every step, in order. Each entry's hash also covers the entry before it, so changing an old entry breaks every link after it. Making this report adds one more entry, which holds the hash of the report.

  #ruled(
    (9mm, 34mm, 13mm, 1fr, 28mm, 92mm),
    ([No.], [Time (UTC)], [Item], [What happened], [By], [Hash of the entry]),
    data.log.map(entry => ([#entry.seq], entry.time, strong(entry.item), wrap(entry.text), wrap(entry.actor), mono(entry.hash, size: 6.6pt)).map(cell => text(8.5pt, cell))),
  )
]

= Method, ratings and limits

#side([Method])[
  TraceStatics reads files and never runs them. Each file was copied, hashed with SHA-256, SHA-1 and MD5, and examined in a separate process with time and memory limits. The original was not changed.
]
#side([Ratings])[
  Each finding is a sign, not proof. It names the rule that raised it, the reason, and the exact place of the evidence.

  #ruled((24mm, 1fr), ([Rating], [What it means]), data.levels.map(entry => (level-mark(entry.level, entry.name), entry.meaning)))
]
#if data.rule_sets.len() > 0 {
  side([Rules])[
    The hash identifies the exact set of rules, so that the examination can be repeated.

    #ruled((1fr, 14mm, 86mm), ([Used for], [Rules], [SHA-256 hash of the rule set]), data.rule_sets.map(entry => (
      entry.items.join(", "), [#entry.rules], mono(entry.sha256, size: 6pt),
    )))
  ]
}
#side([Limits])[
  - A file with no suspicious signs is not proven safe.
  - Password-protected and heavily disguised content may not be readable. Known gaps are listed under "Not covered".
  - Dates and names inside files can be faked. A contradiction shows that something is wrong with a date, not who changed it or why. Dates that agree can still be false.
  - A date without a time zone could mean any of 27 hours. A contradiction is reported only if no time zone could explain it.
  - All times are in UTC unless a time zone is shown.
]
