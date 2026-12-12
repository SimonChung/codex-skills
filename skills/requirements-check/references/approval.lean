-- R004 fixes the case to check. It does not require every applicant to be a manager.
variable {Person : Type} (applicant boss : Person)

theorem conflict (canSign : Person → Prop)
    (r1 : ∀ p, canSign p → p = boss)
    (r2 : ¬ canSign applicant)
    (r3 : ∃ p, canSign p)
    (r4 : applicant = boss) : False := by
  obtain ⟨p, hp⟩ := r3
  apply r2
  rw [r4, ← r1 p hp]
  exact hp

-- Alternative to R001. The upper manager must exist and be a different person.
def eligible (upper p : Person) : Prop :=
  (applicant ≠ boss ∧ p = boss) ∨ (applicant = boss ∧ p = upper)

theorem revised (upper : Person) (distinct : upper ≠ boss) :
    (∃ p, eligible applicant boss upper p) ∧
    ¬ eligible applicant boss upper applicant := by
  by_cases h : applicant = boss
  · subst applicant
    simp [eligible, Ne.symm distinct]
  · simp [eligible, h]

#print axioms conflict
#print axioms revised
